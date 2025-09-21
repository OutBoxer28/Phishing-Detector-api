from flask import Flask, request, jsonify
import joblib
import pandas as pd
from urllib.parse import urlparse
import whois
from datetime import datetime
import requests
from bs4 import BeautifulSoup

print("Loading the trained model...")
model = joblib.load('phishing_model.pkl')
print("Model loaded successfully.")

app = Flask(__name__)


def extract_features(url):
    
    def get_main_domain(netloc):
        parts = netloc.split('.')
        if len(parts) > 2 and parts[-2] in ('co', 'com', 'org', 'net', 'gov', 'edu'):
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    features = {}
    original_parsed_url = urlparse(url)
    original_domain = original_parsed_url.netloc

    features['having_IP_Address'] = 1 if original_domain.replace('.', '').isdigit() else -1
    features['URL_Length'] = 1 if len(url) >= 54 else -1
    features['Shortining_Service'] = 1 if "bit.ly" in url or "t.co" in url else -1
    features['having_At_Symbol'] = 1 if "@" in url else -1
    features['double_slash_redirecting'] = 1 if url.rfind('//') > 6 else -1
    features['Prefix_Suffix'] = 1 if "-" in original_domain else -1
    features['HTTPS_token'] = 1 if "https" in original_domain else -1
    
    try:
        domain_info = whois.whois(original_domain)
        creation_date = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
        age = (datetime.now() - creation_date).days
        features['Domain_registeration_length'] = 1 if age <= 365 else -1
        features['age_of_domain'] = 1 if age <= 365 else -1
    except Exception:
        features['Domain_registeration_length'] = 1
        features['age_of_domain'] = 1

    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36'}
        response = requests.get(url, timeout=5, headers=headers, allow_redirects=True)
        response.raise_for_status()
        
        final_url = response.url
        parsed_url = urlparse(final_url)
        domain = parsed_url.netloc
        main_domain = get_main_domain(domain)
        
        soup = BeautifulSoup(response.content, 'html.parser')
        
        features['SSLfinal_State'] = 1 if parsed_url.scheme == 'https' else -1

        suspicious_anchor_count = 0
        total_anchors = len(soup.find_all('a'))
        for a in soup.find_all('a', href=True):
            href = a['href']
            href_netloc = urlparse(href).netloc
            if not href or href.startswith('#') or "javascript:void(0)" in href:
                suspicious_anchor_count += 1
            elif href_netloc and get_main_domain(href_netloc) != main_domain:
                suspicious_anchor_count += 1
        
        if total_anchors > 0:
            anchor_suspicion_ratio = suspicious_anchor_count / total_anchors
            features['URL_of_Anchor'] = 1 if anchor_suspicion_ratio > 0.67 else (0 if 0.31 <= anchor_suspicion_ratio <= 0.67 else -1)
        else:
            features['URL_of_Anchor'] = -1

        suspicious_form = False
        for form in soup.find_all('form', action=True):
            action = form['action']
            action_netloc = urlparse(action).netloc
            if not action or action == "about:blank" or (action_netloc and get_main_domain(action_netloc) != main_domain):
                suspicious_form = True
                break
        features['SFH'] = 1 if suspicious_form else -1
        
    except (requests.exceptions.RequestException, Exception) as e:
        for feature in ['SSLfinal_State', 'URL_of_Anchor', 'SFH']:
            features[feature] = 1
    
    feature_names = [ 'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol', 'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 'SSLfinal_State', 'Domain_registeration_length', 'Favicon', 'port', 'HTTPS_token', 'Request_URL', 'URL_of_Anchor', 'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL', 'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe', 'age_of_domain', 'DNSRecord', 'web_traffic', 'Page_Rank', 'Google_Index', 'Links_pointing_to_page', 'Statistical_report']
    df = pd.DataFrame([features])
    df = df.reindex(columns=feature_names, fill_value=-1)
    
    return df


@app.route('/predict', methods=['POST'])
def predict():
    try:
        data = request.get_json(force=True)
        url_to_check = data['url']
        
        print(f"Processing request for URL: {url_to_check}")
        
        features = extract_features(url_to_check)
        
        prediction = model.predict(features)
        result_code = int(prediction[0])
        
        result = "Phishing" if result_code == 1 else "Legitimate"
            
        print(f"Prediction result: {result}")
        return jsonify({'url': url_to_check, 'prediction': result})

    except Exception as e:
        print(f"Error processing request: {e}")
        return jsonify({'error': str(e)}), 400

@app.route('/')
def home():
    return "Phishing Detection API is active."

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)