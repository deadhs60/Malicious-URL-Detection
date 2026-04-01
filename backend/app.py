from flask import Flask, request, jsonify
from flask_cors import CORS
import pickle
from feature_extractor import extract_features, rule_based_analysis, get_domain_info, is_domain_valid

app = Flask(__name__)
CORS(app)

model = pickle.load(open('model.pkl', 'rb'))

@app.route('/predict', methods=['POST'])
def predict():
    data = request.json
    url = data.get('url')

    if not is_domain_valid(url):
        return jsonify({
            "result": "Invalid URL ❌",
            "reasons": ["Domain does not exist"],
            "domain_info": {
                "domain": "N/A",
                "ip": "N/A",
                "age": "N/A"
            }
        })

    # Step 1: Rule analysis
    score, reasons = rule_based_analysis(url)

    # Step 2: ML prediction
    features = extract_features(url)
    prediction = model.predict([features])[0]

    # Clean URL condition
    is_clean = (score == 0 and len(url) < 60 and url.count('.') <= 2)

    # Step 4: Final decision
    if score >= 3:
        result = "Malicious 🔴"

    elif is_clean:
        result = "Safe 🟢"   # ✅ override ML for obvious safe URLs

    else:
        result = "Malicious 🔴" if prediction == 1 else "Safe 🟢"

    # Step 5: Always get domain info
    domain_info = get_domain_info(url)

    # Step 6: If safe, give reason too
    if result == "Safe 🟢":
        reasons = ["No suspicious patterns detected"]

    elif result == "Malicious 🔴" and not reasons:
        reasons = ["Detected by Machine Learning model"]

    return jsonify({
        "result": result,
        "reasons": reasons,
        "domain_info": domain_info
    })

if __name__ == '__main__':
    app.run(debug=True)
