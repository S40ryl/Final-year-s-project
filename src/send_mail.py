import smtplib
from email.message import EmailMessage

EMAIL_ADDRESS = 'phongduongminh2306@gmail.com'
EMAIL_PASSWORD = 'cswl ffrn xvvc tclh'
EMAIL_ADDRESS_RECEIVE = 'n20dcat040@student.ptithcm.edu.vn'
def send_mail(url, src_ip, dest_ip):
    print("sending email...")
    msg = EmailMessage()
    msg['Subject'] = 'Detect a suspicious URL'
    msg['From'] = EMAIL_ADDRESS
    msg['To'] = EMAIL_ADDRESS_RECEIVE
    msg.set_content(f'URL: {url} had access from ip {src_ip} to {dest_ip} is a suspicious access\n Please take some necessary action')
    
    with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
        smtp.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
        smtp.send_message(msg)
    print("sending email done")
    return

# send_mail("usas", "sas", "sas")