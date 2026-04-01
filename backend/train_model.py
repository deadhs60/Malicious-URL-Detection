import pandas as pd
import pickle
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from feature_extractor import extract_features

data = pd.read_csv("malicious_phish.csv")

data['type'] = data['type'].map({
    'benign': 0,
    'defacement': 1,
    'phishing': 1,
    'malware': 1
})

min_count = data['type'].value_counts().min()
data_balanced = data.groupby('type').sample(min_count, random_state=42)

X = data_balanced['url'].apply(lambda x: extract_features(x)).tolist()
y = data_balanced['type']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)

model = RandomForestClassifier(n_estimators=50)
model.fit(X_train, y_train)

print("Accuracy:", model.score(X_test, y_test))

pickle.dump(model, open("model.pkl", "wb"))
