from datetime import datetime
from bs4 import BeautifulSoup
import requests
import whois
import time
import re
from datetime import datetime, timezone
import logging

# Tắt hoàn toàn log từ whois
logging.getLogger("whois").addHandler(logging.NullHandler())


from urllib.parse import urlencode


def google_index(url):
    #time.sleep(.6)
    user_agent = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0.3 Safari/605.1.15'
    headers = {'User-Agent': user_agent}
    query = {'q': 'info:' + url}
    google = "https://www.google.com/search?" + urlencode(query)
    data = requests.get(google, headers=headers)
    data.encoding = 'ISO-8859-1'
    soup = BeautifulSoup(data.content, "html.parser")
    # Kiểm tra thông báo về lưu lượng bất thường
    if 'Our systems have detected unusual traffic from your computer network.' in str(soup):
        return -1
    
    # Tìm tất cả các phần tử có class "Gx5Zad xpd EtOod pkphOe"
    elements = soup.find_all(class_="Gx5Zad xpd EtOod pkphOe")
    for element in elements:
        h3_tag = element.find("h3")
        if h3_tag:
            return 0
    return 1
#################################################################################################################################
#               Page Rank from OPR
#################################################################################################################################


def page_rank(domain):
    url = 'https://openpagerank.com/api/v1.0/getPageRank?domains%5B0%5D=' + domain
    try:
        request = requests.get(url, headers={'API-OPR':'g048oco80s8w0kgskcw800wocwswwkk4008ckg0c'})
        result = request.json()
        result = result['response'][0]['page_rank_integer']
        if result:
            return result
        else:
            return 0
    except:
        return -1

#################################################################################################################################
#               Domain age of a url
#################################################################################################################################

import json

def domain_age(domain):
    try:
        # print("Start")
        res = whois.whois(domain)
        # print("WHOIS Response:")
        # print(res)

        creation_date = res.creation_date
        # print("Raw Creation Date:")
        # print(creation_date)
        if creation_date is None:
            # Trường hợp không có thông tin ngày tạo
            return -2
        
        if isinstance(creation_date, list):
            # Normalize dates to UTC for comparison
            creation_date = [
                dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
                for dt in creation_date
            ]
            # Pick the earliest date
            creation_date = min(creation_date)
        elif creation_date and not creation_date.tzinfo:
            # If it's a single naive datetime, make it UTC
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        
        if creation_date:
            today = datetime.now(timezone.utc)  # Use UTC for consistency
            domain_age = (today - creation_date).days
            # print(f"Domain Age: {domain_age} days")
            return domain_age
        else:
            # print("No creation date found.")
            return 0
        
    except whois.parser.PywhoisError:
        # Lỗi không tìm thấy thông tin WHOIS
        return -2
    
    except Exception as e:
        # print(f"Error querying WHOIS for {domain}: {e}")
        return -1
#################################################################################################################################
#               Domain registration age 
#################################################################################################################################

def domain_registration_length(domain):
    try:
        # print("Start")
        res = whois.whois(domain)
        # print("WHOIS Response:")
        # print(res)

        expiration_date = res.expiration_date
        # print("Raw Expiration Date:")
        # print(expiration_date)

        if isinstance(expiration_date, list):
            # Normalize dates to UTC for comparison
            expiration_date = [
                dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
                for dt in expiration_date
            ]
            # Pick the earliest date
            expiration_date = min(expiration_date)
        elif expiration_date and not expiration_date.tzinfo:
            # If it's a single naive datetime, make it UTC
            expiration_date = expiration_date.replace(tzinfo=timezone.utc)
        
        if expiration_date:
            today = datetime.now(timezone.utc)  # Use UTC for consistency
            days_left = (expiration_date - today).days
            # print(f"Days until expiration: {days_left}")
            return days_left
        else:
            # print("No expiration date found.")
            return 0
    except Exception as e:
        # print(f"Error querying WHOIS for {domain}: {e}")
        return -1

