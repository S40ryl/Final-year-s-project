import feature_extractor as fe
from keras.models import load_model
from sklearn.preprocessing import StandardScaler
import joblib
import logging

# Tắt toàn bộ log
logging.disable(logging.CRITICAL)

import pandas as pd
import numpy as np
import tensorflow as tf
tf.get_logger().setLevel('ERROR')  # Chỉ hiển thị lỗi nghiêm trọng


def scaler_and_predict(df):
    
    scaler = joblib.load('scaler.joblib')

    X_data = df.values
    X_data_scaled = scaler.transform(X_data)
    X_data_scaled_reshaped = np.repeat(X_data_scaled[:, np.newaxis, :], 2, axis=1)

    model = load_model("lstm_model.keras")
    prediction_prob = model.predict(X_data_scaled_reshaped)

    # print(prediction_prob)
    prediction = np.argmax(prediction_prob, axis=1)
    # print(prediction)
    if(prediction == [0]):
        return 1
    elif(prediction == [1]):
        return 2
    return 0
    
def predict(url):
    columns_need = [
    "google_index", "page_rank", "nb_hyperlinks", "nb_www", "domain_age",
    "ratio_extHyperlinks", "phish_hints", "longest_word_path", "ratio_intHyperlinks",
    "safe_anchor", "ratio_digits_url", "length_url", "char_repeat", "ratio_extRedirection",
    "length_hostname", "length_words_raw", "avg_word_path", "longest_words_raw",
    "nb_dots", "domain_registration_length", "ratio_digits_host", "nb_slash",
    "shortest_word_host", "links_in_tags", "avg_words_raw"
    ]
    features = fe.extract_features(url)
    if(features == False):
        print("Can't get html content")
        print("Wait for next URL")
        return 0
    df = pd.DataFrame([features], columns=columns_need)
    pd.set_option('display.max_rows',None)
    pd.set_option('display.max_columns',None)

    # print(df)
    return scaler_and_predict(df)


