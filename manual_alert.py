import requests

url = "http://127.0.0.1:8000/api/ingest/json/client_01?hostname=svsr"

data = {
    "messages": [
        {
            "event_type": "network",
            "source_ip": "127.0.0.1",
            "dest_ip": "8.8.8.8",
            "source_port": 54321,
            "dest_port": 4444,
            "protocol": "TCP"
        }
    ]
}

try:
    print("🚀 Backend şemasına göre log gönderiliyor...")
    response = requests.post(url, json=data)
    
    print(f"Status Kodu: {response.status_code}")
    print(f"Sunucu Yanıtı: {response.json()}")
    
    if response.status_code == 200:
        print("\n✅ BAŞARILI! Şema tam oturdu. Backend terminalinde ALERT'i kontrol et.")
    else:
        print("\n❌ Bir şeyler hala uymuyor, hata mesajını oku.")
        
except Exception as e:
    print(f"❌ Bağlantı hatası: {e}")