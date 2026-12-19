SELECT COUNT(*) AS total_connections
FROM network_connections;

SELECT label, COUNT(*) AS total
FROM network_connections
GROUP BY label;

SELECT attack_type, COUNT(*) AS total
FROM network_connections
WHERE label = 1
GROUP BY attack_type
ORDER BY total DESC
LIMIT 10;

SELECT protocol_type, COUNT(*) AS total_attacks
FROM network_connections
WHERE label = 1
GROUP BY protocol_type
ORDER BY total_attacks DESC;

SELECT model_name,
       COUNT(*) AS total_predictions,
       SUM(correct) AS correct_predictions,
       ROUND(AVG(correct) * 100, 2) AS accuracy
FROM predictions
GROUP BY model_name;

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

SELECT model_name,
       COUNT(*) AS false_alarms
FROM predictions
WHERE actual_label = 0
AND predicted_label = 1
GROUP BY model_name;

