from flask import Flask, render_template, request
import pandas as pd
import matplotlib.pyplot as plt
import os
from datetime import datetime

# Khởi tạo Flask app
app = Flask(__name__)

# Đường dẫn file CSV mặc định
DEFAULT_FILE = 'urls.csv'

# Route trang chính
@app.route('/')
def index():
    group_options = ['day', 'month', 'year', 'today']
    return render_template('index.html', group_options=group_options)

# Route xử lý thống kê
@app.route('/statistics', methods=['POST'])
def statistics():
    group_by = request.form.get('group_by', 'day')

    # Kiểm tra file CSV
    if not os.path.exists(DEFAULT_FILE):
        return "Không tìm thấy file urls.csv.", 400

    # Xử lý file CSV
    data = pd.read_csv(DEFAULT_FILE)
    data['timestamp'] = pd.to_datetime(data['timestamp'], errors='coerce')
    data = data.dropna(subset=['timestamp'])

    # Nhóm dữ liệu theo thời gian
    if group_by == 'day':
        data['time_group'] = data['timestamp'].dt.date
    elif group_by == 'month':
        data['time_group'] = data['timestamp'].dt.month_name()
    elif group_by == 'year':
        data['time_group'] = data['timestamp'].dt.year
    elif group_by == 'today':
        today = datetime.today().date()
        data = data[data['timestamp'].dt.date == today]
        data['time_group'] = data['timestamp'].dt.hour

    # Thống kê URL
    stats = data.groupby(['time_group', 'prediction']).size().unstack(fill_value=0)
    stats.columns = ['Safe', 'Phishing']

    # Lưu biểu đồ
    # Tạo biểu đồ cột riêng biệt
    fig, ax = plt.subplots(figsize=(10, 5))
    stats.plot(kind='bar', ax=ax, color=['violet', 'red'], width=0.8)  # Không sử dụng stacked=True
    ax.set_title(f"Thống kê URL an toàn và không an toàn theo {group_by.capitalize()}")
    ax.set_xlabel("Thời gian")
    ax.set_ylabel("Số lượng URL")
    plt.xticks(rotation=0)
    plt.tight_layout()
    image_path = os.path.join('static', 'statistics.png')
    plt.savefig(image_path, format='png', dpi=300)
    plt.close()

    # Lấy danh sách URL
    safe_urls = data[data['prediction'] == 0]['url'].tolist()
    phishing_urls = data[data['prediction'] == 1]['url'].tolist()

    return render_template(
        'result.html',
        group_by=group_by,
        safe_urls=safe_urls,
        phishing_urls=phishing_urls,
        image_url=image_path
    )

# Chạy ứng dụng
if __name__ == '__main__':
    app.run(debug=True)
