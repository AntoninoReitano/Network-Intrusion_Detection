# Network Intrusion Detection

**Author:** Anthony Reitano  
**Course:** CS 210 – Data Management in Data Science  


## Project Overview

The project I did uses the NSL-KDD dataset to classify network connections as normal or malicious. It combines data preprocessing, SQLite database management, exploratory data analysis, and supervised machine learning using logistic regression and random forest. I worked super hard on this project so i can add it to my github, I treated this as an actual project for my career goals.

## Requirements

- Python 3
- pandas
- NumPy
- Matplotlib
- scikit-learn
- SQLite (included with Python)

## How to Run

Open a terminal in the main project directory and install the required dependencies:

`python -m pip install -r requirements.txt`

Run the program:

`python main.py`

The program automatically processes the dataset, creates the SQLite database, executes seven SQL queries, trains both machine learning models, evaluates their performance, and generates six visualizations.

## Project Results

Logistic regression achieved an accuracy of 75.36%, while random forest achieved an accuracy of 77.95%. Random forest performed better across accuracy, precision, recall, and F1-score.

## Dataset

The project uses the NSL-KDD dataset, containing 125,973 training records and 22,544 testing records.

## Project Files

- `main.py`: Main Python 
- `requirements.txt`: Python dependencies.
- `data/`: Training and testing datasets.
- `database/`: SQLite database, schema, and SQL queries.
- `visualization/`: Six generated visualizations.