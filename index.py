import requests
import time
import urllib.parse

API_KEY = "1a340d8fa58f0f289b8275a573f125c54c0c124015f1989438b5888e0d463e76"

print("digite aqui seu site")
site1 = input("")
urls = [
    site1
]

def analisar_url(url):

    resp = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers={"x-apikey": API_KEY},
        data={"url": url}
    )
    analysis_id = resp.json()["data"]["id"]

    time.sleep(3)  
    result = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers={"x-apikey": API_KEY}
    )

    stats = result.json()["data"]["attributes"]["stats"]

    dominio = urllib.parse.urlparse(url).netloc  # extrai o domínio da URL
    domain_info = requests.get(
        f"https://www.virustotal.com/api/v3/domains/{dominio}",
        headers={"x-apikey": API_KEY}
    )

    reputation = domain_info.json()["data"]["attributes"]["reputation"]

    if reputation < 0:
        reputacao_txt = "negativa"
    elif reputation == 0:
        reputacao_txt = "neutra"
    else:
        reputacao_txt = "positiva"

    print(f"\n🔎 Resultado para: {url}")
    print(f"  Malicioso:  {stats['malicious']}")
    print(f"  Suspeito: {stats['suspicious']}")
    print(f"  Inofensivo:   {stats['harmless']}")
    print(f"  Nao Detectado: {stats['undetected']}")
    print(f" Sua reputação é: {reputacao_txt}, com score: {reputation}")

for url in urls:
    analisar_url(url)
