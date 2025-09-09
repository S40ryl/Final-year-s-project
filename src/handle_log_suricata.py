import json
import time
import geoip2.database
import predict_phishing as pp
import logging
import send_mail as sm
import csv
from datetime import datetime
# Tắt toàn bộ log
logging.disable(logging.CRITICAL)

csv_file = "/home/user/Desktop/IDS/statistic/urls.csv"
# Đường dẫn đến file log Suricata và cơ sở dữ liệu ASN
log_file = "/var/log/suricata/eve.json"
asn_db_path = "GeoLite2-ASN.mmdb"

# Danh sách blacklist các ASN 
black_asns = {18403, 15133 ,7552, 41231, 15169, 36040, 15133, 32381, 36040, 36384, 36492, 41264, 43515, 45566, 139070, 139190, 394725, 395973, 396982, }  # Đây là một ví dụ, bạn có thể thêm các ASN khác của Google nếu cần

# Biến toàn cục để lưu trạng thái của các trang web đã xử lý và các URL đã xử lý
processed_hosts_https = set()
processed_hosts_http = set()
processed_asns = set()  # Biến mới để theo dõi ASN đã xử lý

# Hàm lưu URL vào CSV
def save_prediction_to_csv(url, prediction):
    """
    Lưu thông tin dự đoán vào file CSV.
    :param url: URL được dự đoán
    :param prediction: Kết quả dự đoán (0: không nguy hiểm, 1: nguy hiểm)
    """
    with open(csv_file, mode='a', newline='', encoding='utf-8') as file:
        writer = csv.writer(file)
        # Ghi thông tin vào file
        writer.writerow([datetime.now().isoformat(), url, prediction])

# Hàm tra cứu ASN từ địa chỉ IP
def get_asn_from_ip(ip, reader):
    try:
        response = reader.asn(ip)
        return response.autonomous_system_number, response.autonomous_system_organization
    except Exception:
        return None, None

# Hàm kiểm tra xem ASN có thuộc Google không
def is_google_asn(asn):
    return asn in black_asns

# Hàm xử lý URL 
def process_url(url, src_ip, dest_ip):
  
    is_legit = pp.predict(url)
    if(is_legit == 1):# Legit
        print(f"URL {url} is safe")
        save_prediction_to_csv(url, 0)
        print("Wait for next URL")
        return
    elif(is_legit == 2):# phishing
        print(f"{url} is a suspicious URL src_ip: {src_ip} - dest_ip: {dest_ip}\n URL: {url}")
        sm.send_mail(url, src_ip, dest_ip)
        save_prediction_to_csv(url, 1)
        print("Wait for next URL")
        return
    return

# Hàm phân tích log HTTP và HTTPS
def process_log(log_line, reader):
    try:
        log_data = json.loads(log_line)
        event_type = log_data.get("event_type")

        # Xử lý log HTTP
        if event_type == "http":
            host = log_data.get("http", {}).get("hostname")
            url = log_data.get("http", {}).get("url")
            dest_ip = log_data.get("dest_ip")
            src_ip = log_data.get("src_ip")

            if host and host not in processed_hosts_http:
                processed_hosts_http.add(host)
                asn, org = get_asn_from_ip(dest_ip, reader)
                # Nếu ASN là của Google, bỏ qua xử lý log này
                if is_google_asn(asn):
                    return
                # Kiểm tra xem ASN đã được xử lý chưa
                if asn in processed_asns:
                    return
                else:
                    processed_asns.add(asn)  # Đánh dấu ASN đã được xử lý


                # Xử lý URL nếu chưa được xử lý
                full_http_url = "http://" + host + url
                print("Detect a url: ")
                print(f"{full_http_url} - Dest IP: {dest_ip}")
                print("-" * 50)
                process_url(full_http_url, src_ip, dest_ip)

        # Xử lý log HTTPS (TLS)
        elif event_type == "tls":
            sni = log_data.get("tls", {}).get("sni")
            dest_ip = log_data.get("dest_ip")
            src_ip = log_data.get("src_ip")

            if sni and sni not in processed_hosts_https:
                processed_hosts_https.add(sni)
                asn, org = get_asn_from_ip(dest_ip, reader)

                # Nếu ASN là của Google, bỏ qua xử lý log này
                if is_google_asn(asn):
                    return

                # Kiểm tra xem ASN đã được xử lý chưa
                if asn in processed_asns:
                    return
                else:
                    processed_asns.add(asn)  # Đánh dấu ASN đã được xử lý
                # Xử lý URL HTTPS
                full_https_url = "https://" + sni
                print("Detect a url: ")
                print(f"{full_https_url} - Dest IP: {dest_ip}")
                print("-" * 50)
                process_url(full_https_url, src_ip, dest_ip)

    except json.JSONDecodeError:
        print("Không thể phân tích JSON:", log_line)

# Hàm theo dõi file log theo thời gian thực
def tail_log(file_path, asn_db_path):
    with geoip2.database.Reader(asn_db_path) as reader:
        with open(file_path, "r") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.1)
                    continue
                process_log(line, reader)

# Chạy chương trình
if __name__ == "__main__":
    try:
        print("Đang theo dõi log HTTP/HTTPS từ Suricata...")
        tail_log(log_file, asn_db_path)
    except KeyboardInterrupt:
        print("\nĐã dừng chương trình.")
