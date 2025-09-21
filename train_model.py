import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import joblib

print("Starting model training process...")

column_names = [
    'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
    'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain',
    'SSLfinal_State', 'Domain_registeration_length', 'Favicon', 'port',
    'HTTPS_token', 'Request_URL', 'URL_of_Anchor', 'Links_in_tags', 'SFH',
    'Submitting_to_email', 'Abnormal_URL', 'Redirect', 'on_mouseover',
    'RightClick', 'popUpWidnow', 'Iframe', 'age_of_domain', 'DNSRecord',
    'web_traffic', 'Page_Rank', 'Google_Index', 'Links_pointing_to_page',
    'Statistical_report', 'Result'
]

try:
    data = pd.read_csv('phishing_data.csv', header=None, names=column_names)
    print("Data loaded successfully with correct column names.")
except FileNotFoundError:
    print("Error: 'phishing_data.csv' not found. Please place it in the same directory.")
    exit()

X = data.drop(columns=['Result'])
y = data['Result']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
print("Data split complete.")

model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
print("Training the Random Forest model...")
model.fit(X_train, y_train)
print("Model training complete.")

predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)
print(f"Model Accuracy on Test Set: {accuracy * 100:.2f}%")

joblib.dump(model, 'phishing_model.pkl')
print("Model saved to phishing_model.pkl.")