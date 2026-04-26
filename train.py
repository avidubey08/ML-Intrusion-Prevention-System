import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.ensemble import RandomForestClassifier
from sklearn.ensemble import VotingClassifier


def load_and_clean_data(filepath, max_rows=None, skip_rows=None):
    if skip_rows:
        rows_to_skip = range(1, skip_rows + 1)
        dataset = pd.read_csv(filepath, skiprows=rows_to_skip, nrows=max_rows)
    else:
        dataset = pd.read_csv(filepath, nrows=max_rows) if max_rows else pd.read_csv(filepath)
    
    messy_column = 'tunnel_parents   label   detailed-label'
    if messy_column in dataset.columns:
        dataset[['tunnel_parents', 'label', 'detailed-label']] = dataset[messy_column].str.split(n=2, expand=True)
    
    useless_columns = ['ts', 'uid', 'id.orig_h', 'id.resp_h', 'local_orig', 'local_resp', 'tunnel_parents', 'detailed-label', messy_column]
    return dataset.drop(columns=useless_columns, errors='ignore')

print("1. Loading datasets...")
data_17 = load_and_clean_data('data/data_17.csv')
data_19 = load_and_clean_data('data/data_19.csv', max_rows=50000)
data_23 = load_and_clean_data('data/data_23.csv', max_rows=50000)

master_dataset = pd.concat([data_17, data_19, data_23], ignore_index=True)

master_dataset['label'] = master_dataset['label'].map({'Benign': 0, 'Malicious': 1})
master_dataset = master_dataset.replace('-', 0).fillna(0)


print("2. Aligning features with live sniffer...")
# keep what the sniffer can see
live_capture_features = ['duration', 'orig_bytes', 'orig_pkts', 'proto', 'label']

available_columns = [col for col in live_capture_features if col in master_dataset.columns]
master_dataset = master_dataset[available_columns]

numeric_columns = ['duration', 'orig_bytes', 'orig_pkts']
for col in numeric_columns:
    if col in master_dataset.columns:
        master_dataset[col] = pd.to_numeric(master_dataset[col], errors='coerce').fillna(0)

if 'proto' in master_dataset.columns:
    master_dataset = pd.get_dummies(master_dataset, columns=['proto'])


print("3. Training the AI Engine...")
X_features = master_dataset.drop(columns=['label'])
y_labels = master_dataset['label'].astype(int)

X_train, X_test, y_train, y_test = train_test_split(X_features, y_labels, test_size=0.2, random_state=42)

data_scaler = StandardScaler()
X_train_scaled = data_scaler.fit_transform(X_train)
X_test_scaled = data_scaler.transform(X_test)

decision_tree = DecisionTreeClassifier(max_depth=10, random_state=42)
logistic_regression = LogisticRegression(max_iter=1000, random_state=42)

voting_model = VotingClassifier(
    estimators=[('dt', decision_tree), ('lr', logistic_regression)], 
    voting='hard'
)

voting_model.fit(X_train_scaled, y_train)
voting_predictions = voting_model.predict(X_test_scaled)
print(classification_report(y_test, voting_predictions, target_names=['0: Benign', '1: Malicious']))


joblib.dump(voting_model, 'anomaly_detector_model.pkl')
joblib.dump(data_scaler, 'data_scaler.pkl')
print("4. Success! Model and Scaler are aligned with the live Sniffer and saved.")