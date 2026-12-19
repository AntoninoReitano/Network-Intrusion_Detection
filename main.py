import pandas as pd
import numpy as np
import sqlite3
import matplotlib.pyplot as plt
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    ConfusionMatrixDisplay
)

train = pd.read_csv("data/archive/KDDTrain+.txt", header=None)
test = pd.read_csv("data/archive/KDDTest+.txt", header=None)
print("Training dataset:", train.shape)
print("Testing dataset:", test.shape)
print(train.head())

# Define NSL-KDD columns soon
columns = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "attack_type", "difficulty"
]

train.columns = columns
test.columns = columns
print("\nDataset with column names:")
print(train.head())
print("\nMissing values:")
print(train.isnull().sum().sum())
print("\nDuplicate records:")
print(train.duplicated().sum())
train = train.drop_duplicates()
test = test.drop_duplicates()
train = train.dropna()
test = test.dropna()
print("\nCleaned training dataset:", train.shape)
print("Cleaned testing dataset:", test.shape)
train["label"] = (train["attack_type"] != "normal").astype(int)
test["label"] = (test["attack_type"] != "normal").astype(int)
print("\nTraffic classification:")
print(train["label"].value_counts())
print("\nAttack types:")
print(train["attack_type"].value_counts())
conn = sqlite3.connect("database/intrusion_detection.db")
train_db = train.copy()
test_db = test.copy()
train_db["dataset"] = "training"
test_db["dataset"] = "testing"
network_data = pd.concat(
    [train_db, test_db], ignore_index=True
)

network_data.index.name = "connection_id"
network_data.to_sql(
    "network_connections",
    conn,
    if_exists="replace",
    index=True
)
# Ensure each connection has a unique identifier
conn.execute("""
CREATE UNIQUE INDEX IF NOT EXISTS connection_id_index
ON network_connections(connection_id);
""")
conn.commit()
print("\nDatabase created successfully!")

query1 = """
SELECT COUNT(*) AS total_connections
FROM network_connections;
"""
print("\nTotal network connections:")
print(pd.read_sql_query(query1, conn))

query2 = """
SELECT label, COUNT(*) AS total
FROM network_connections
GROUP BY label;
"""
print("\nNormal vs malicious connections:")
print(pd.read_sql_query(query2, conn))

query3 = """
SELECT attack_type, COUNT(*) AS total
FROM network_connections
WHERE label = 1
GROUP BY attack_type
ORDER BY total DESC
LIMIT 10;
"""
print("\nTop 10 attack types:")
print(pd.read_sql_query(query3, conn))

query4 = """
SELECT protocol_type, COUNT(*) AS total_attacks
FROM network_connections
WHERE label = 1
GROUP BY protocol_type
ORDER BY total_attacks DESC;
"""
print("\nAttacks by protocol:")
print(pd.read_sql_query(query4, conn))
conn.close()
conn = sqlite3.connect("database/intrusion_detection.db")
conn.execute("DROP TABLE IF EXISTS predictions;")
conn.commit()
schema = conn.execute("""
SELECT sql
FROM sqlite_master
WHERE type = 'table'
AND name = 'network_connections';
""").fetchone()[0]

with open("database/schema.sql", "w") as file:
    file.write(schema + ";\n")

conn.close()

print("Database schema exported successfully!")
traffic_counts = network_data["label"].value_counts().sort_index()

plt.figure(figsize=(8, 5))
plt.bar(["Normal", "Malicious"], traffic_counts.values,
        color=["green", "red"])
plt.title("Normal vs Malicious Network Traffic")
plt.xlabel("Traffic Classification")
plt.ylabel("Number of Connections")
plt.tight_layout()
plt.savefig("visualization/traffic_distribution.png")
plt.close()

attacks = network_data[network_data["label"] == 1]
top_attacks = attacks["attack_type"].value_counts().head(10)

plt.figure(figsize=(10, 6))
top_attacks.plot(kind="bar", color="steelblue")
plt.title("Top 10 Network Attack Types")
plt.xlabel("Attack Type")
plt.ylabel("Number of Attacks")
plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig("visualization/top_attacks.png")
plt.close()

protocol_counts = attacks["protocol_type"].value_counts()

plt.figure(figsize=(8, 6))
plt.pie(protocol_counts.values,
        labels=protocol_counts.index,
        autopct="%1.1f%%",
        startangle=90)
plt.title("Malicious Traffic by Network Protocol")
plt.tight_layout()
plt.savefig("visualization/protocol_attacks.png")
plt.close()

print("\nAll visualizations saved successfully!")

# Machine learning data preparation
X_train = train.drop(columns=["attack_type", "difficulty", "label"])
X_test = test.drop(columns=["attack_type", "difficulty", "label"])

y_train = train["label"]
y_test = test["label"]

categorical = ["protocol_type", "service", "flag"]

numerical = [
    col for col in X_train.columns
    if col not in categorical
]

print("\nMachine learning data prepared!")
print("Training features:", X_train.shape)
print("Testing features:", X_test.shape)


def create_preprocessor():
    return ColumnTransformer(
        transformers=[
            ("categorical",
             OneHotEncoder(handle_unknown="ignore"),
             categorical),

            ("numerical",
             StandardScaler(),
             numerical)
        ]
    )
print("\nTraining logistic regression model...")

logistic_model = Pipeline([
    ("preprocessing", create_preprocessor()),
    ("model", LogisticRegression(
        max_iter=2000,
        random_state=42
    ))
])

logistic_model.fit(X_train, y_train)
logistic_predictions = logistic_model.predict(X_test)

print("Logistic regression training complete!")

# Random forest model

print("\nTraining random forest model...")

forest_model = Pipeline([
    ("preprocessing", create_preprocessor()),
    ("model", RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    ))
])

forest_model.fit(X_train, y_train)
forest_predictions = forest_model.predict(X_test)

print("Random forest training complete!")

def evaluate_model(name, actual, predictions):

    accuracy = accuracy_score(actual, predictions)
    precision = precision_score(actual, predictions)
    recall = recall_score(actual, predictions)
    f1 = f1_score(actual, predictions)

    print("\n" + name + " Results")
    print("Accuracy:", round(accuracy, 4))
    print("Precision:", round(precision, 4))
    print("Recall:", round(recall, 4))
    print("F1 Score:", round(f1, 4))
    print("Confusion Matrix:")
    print(confusion_matrix(actual, predictions))

    return {
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    }

logistic_results = evaluate_model(
    "Logistic Regression",
    y_test,
    logistic_predictions
)

forest_results = evaluate_model(
    "Random Forest",
    y_test,
    forest_predictions
)

ConfusionMatrixDisplay.from_predictions(
    y_test,
    logistic_predictions,
    display_labels=["Normal", "Malicious"],
    cmap="Blues"
)

plt.title("Logistic Regression Confusion Matrix")
plt.tight_layout()
plt.savefig("visualization/logistic_confusion_matrix.png")
plt.close()
# Random forest confusion matrix

ConfusionMatrixDisplay.from_predictions(
    y_test,
    forest_predictions,
    display_labels=["Normal", "Malicious"],
    cmap="Greens"
)

plt.title("Random Forest Confusion Matrix")
plt.tight_layout()
plt.savefig("visualization/random_forest_confusion_matrix.png")
plt.close()

# Compare model performance

results = pd.DataFrame([
    logistic_results,
    forest_results
])
print("\nModel Comparison:")
print(results)
results.set_index("Model").plot(
    kind="bar",
    figsize=(10, 6)
)
plt.title("Machine Learning Model Comparison")
plt.ylabel("Performance Score")
plt.xlabel("Machine Learning Model")
plt.ylim(0, 1)
plt.xticks(rotation=0)
plt.legend(loc="lower right")
plt.tight_layout()
plt.savefig("visualization/model_comparison.png")
plt.close()
print("\nMachine learning visualizations saved!")

# Store machine learning predictions in SQLite

conn = sqlite3.connect("database/intrusion_detection.db")

conn.execute("PRAGMA foreign_keys = ON;")

conn.execute("DROP TABLE IF EXISTS predictions;")

conn.execute("""
CREATE TABLE predictions (
    prediction_id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id INTEGER NOT NULL,
    model_name TEXT NOT NULL,
    predicted_label INTEGER NOT NULL,
    actual_label INTEGER NOT NULL,
    correct INTEGER NOT NULL,
    FOREIGN KEY (connection_id)
        REFERENCES network_connections(connection_id)
);
""")
print("\nPredictions table created successfully!")

test_ids = network_data[
    network_data["dataset"] == "testing"
].index.to_numpy()

def save_predictions(model_name, predictions):

    prediction_data = pd.DataFrame({
        "connection_id": test_ids,
        "model_name": model_name,
        "predicted_label": predictions,
        "actual_label": y_test.to_numpy(),
        "correct": (
            predictions == y_test.to_numpy()
        ).astype(int)
    })

    prediction_data.to_sql(
        "predictions",
        conn,
        if_exists="append",
        index=False
    )


save_predictions(
    "Logistic Regression",
    logistic_predictions
)

save_predictions(
    "Random Forest",
    forest_predictions
)
conn.commit()
print("\nAll model predictions saved to database!") 

query5 = """
SELECT model_name,
       COUNT(*) AS total_predictions,
       SUM(correct) AS correct_predictions,
       ROUND(AVG(correct) * 100, 2) AS accuracy
FROM predictions
GROUP BY model_name;
"""

print("\nModel Accuracy from SQL:")
print(pd.read_sql_query(query5, conn))

query6 = """
SELECT p.model_name,
       n.attack_type,
       COUNT(*) AS missed_attacks
FROM predictions p
JOIN network_connections n
ON p.connection_id = n.connection_id
WHERE p.actual_label = 1
AND p.predicted_label = 0
GROUP BY p.model_name, n.attack_type
ORDER BY missed_attacks DESC
LIMIT 10;
"""
print("\nMost Commonly Missed Attacks:")
print(pd.read_sql_query(query6, conn))

query7 = """
SELECT model_name,
       COUNT(*) AS false_alarms
FROM predictions
WHERE actual_label = 0
AND predicted_label = 1
GROUP BY model_name;
"""
print("\nFalse Alarms by Model:")
print(pd.read_sql_query(query7, conn))

# Export the complete database schema

schema = conn.execute("""
SELECT sql
FROM sqlite_master
WHERE sql IS NOT NULL
AND name NOT LIKE 'sqlite_%'
AND type IN ('table', 'index')
ORDER BY CASE WHEN type = 'table' THEN 0 ELSE 1 END;
""").fetchall()

with open("database/schema.sql", "w") as file:
    for item in schema:
        file.write(item[0] + ";\n\n")

# Export all SQL queries

with open("database/queries.sql", "w") as file:

    for query in [
        query1, query2, query3, query4,
        query5, query6, query7
    ]:
        file.write(query.strip() + "\n\n")

violations = conn.execute(
    "PRAGMA foreign_key_check;"
).fetchall()
print("\nForeign key violations:", len(violations))
conn.close()
print("\nDatabase schema and queries updated!")
print("Project implementation complete!")

