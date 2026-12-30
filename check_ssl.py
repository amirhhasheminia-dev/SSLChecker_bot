import os
import socket
import ssl
import requests
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtensionOID, AuthorityInformationAccessOID
from cryptography.hazmat.primitives import hashes

# خواندن مقادیر حساس از Environment Variables گیت‌هاب
BALE_BOT_TOKEN = os.environ.get("BALE_BOT_TOKEN")
CHAT_ID = os.environ.get("BALE_CHAT_ID")
# دامنه یا دامنه‌هایی که می‌خواهید چک شوند
TARGET_DOMAINS = ["farsnews.ir","a.next-portal.com"]  # دامنه خود را اینجا وارد کنید


def send_bale_message(text):
    if not BALE_BOT_TOKEN or not CHAT_ID:
        print("خطا: توکن بله یا چت‌آیدی تنظیم نشده است.")
        return
    url = f"https://tapi.bale.ai/bot{BALE_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": CHAT_ID,
        "text": text,
    }
    resp = requests.post(url, json=payload, timeout=15)
    print(f"نتیجه ارسال پیام به بله: {resp.status_code}")


def check_domain_ssl(hostname, port=443):
    try:
        # ۱. دریافت گواهی از دامنه
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(cert_der)

        # ۲. استخراج اندپوینت‌های OCSP
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        ocsp_urls = [d.access_location.value for d in aia if d.access_method == AuthorityInformationAccessOID.OCSP]
        ca_issuers = [d.access_location.value for d in aia if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS]

        if not ocsp_urls or not ca_issuers:
            return f"⚠️ {hostname}: فیلدهای OCSP/CA-Issuer در گواهی یافت نشدند."

        # ۳. دریافت گواهی صادرکننده
        issuer_resp = requests.get(ca_issuers[0], timeout=10)
        try:
            issuer_cert = x509.load_der_x509_certificate(issuer_resp.content)
        except Exception:
            issuer_cert = x509.load_pem_x509_certificate(issuer_resp.content)

        # ۴. ساخت و ارسال درخواست OCSP
        builder = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer_cert, hashes.SHA1())
        req = builder.build()

        ocsp_resp = requests.post(
            ocsp_urls[0],
            data=req.public_bytes(x509.Encoding.DER),
            headers={"Content-Type": "application/ocsp-request"},
            timeout=10
        )

        if ocsp_resp.status_code != 200:
            return f"❌ {hostname}: خطای سرور OCSP با کد {ocsp_resp.status_code}"

        res = ocsp.load_der_ocsp_response(ocsp_resp.content)

        # ۵. ارزیابی وضعیت
        if res.certificate_status == ocsp.OCSPCertStatus.GOOD:
            status_text = "✅ گواهی سالم و معتبر است (GOOD)"
        elif res.certificate_status == ocsp.OCSPCertStatus.REVOKED:
            status_text = f"🚨 هشدار! باطل شده است (REVOKED)!\nعلت: {res.revocation_reason}"
        else:
            status_text = "❓ وضعیت نامشخص (UNKNOWN)"

        expiry = cert.not_valid_after_utc.strftime("%Y-%m-%d")
        return f"🌐 دامنه: {hostname}\nوضعیت: {status_text}\nانقضا: {expiry}"

    except Exception as e:
        return f"❌ خطا در بررسی {hostname}:\n{str(e)}"


if __name__ == "__main__":
    reports = []
    for domain in TARGET_DOMAINS:
        reports.append(check_domain_ssl(domain))

    final_message = "🔒 گزارش روزانه وضعیت SSL:\n\n" + "\n\n".join(reports)
    print(final_message)
    send_bale_message(final_message)
