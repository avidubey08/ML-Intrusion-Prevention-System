from flask import Flask, request, jsonify
import joblib
import pandas as pd

app = Flask(__name__)

anomaly_model = joblib.load('anomaly_detector_model.pkl')
data_scaler = joblib.load('data_scaler.pkl')
expected_columns = list(data_scaler.feature_names_in_)

@app.route('/predict', methods=['POST'])
def analyze_traffic_flow():
    incoming_flow_data = request.json
    flow_dataframe = pd.DataFrame(0.0, index=[0], columns=expected_columns)
    
    if 'orig_bytes' in expected_columns:
        flow_dataframe.at[0, 'orig_bytes'] = float(incoming_flow_data.get('orig_bytes', 0))
    if 'orig_pkts' in expected_columns:
        flow_dataframe.at[0, 'orig_pkts'] = float(incoming_flow_data.get('orig_pkts', 0))
    if 'duration' in expected_columns:
        flow_dataframe.at[0, 'duration'] = float(incoming_flow_data.get('duration', 0.0))
        
    protocol_type = incoming_flow_data.get('protocol', 0)
    if protocol_type == 1 and 'proto_tcp' in expected_columns:
        flow_dataframe.at[0, 'proto_tcp'] = 1.0
    elif protocol_type == 2 and 'proto_udp' in expected_columns:
        flow_dataframe.at[0, 'proto_udp'] = 1.0
    elif protocol_type == 0 and 'proto_icmp' in expected_columns:
        flow_dataframe.at[0, 'proto_icmp'] = 1.0
        
    scaled_flow_data = data_scaler.transform(flow_dataframe)
    ai_prediction = anomaly_model.predict(scaled_flow_data)[0]
    
    final_verdict = "SAFE"
    if ai_prediction == 1:
        final_verdict = "MALICIOUS"
        
    return jsonify({"verdict": final_verdict})

if __name__ == '__main__':
    app.run(port=5000)