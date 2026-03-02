import requests
import time
import json

API_KEY = "cfc797f1-9c8d-4877-9c20-279b93e79b0b"  

def fetch_all_cves():
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    start = 0
    page_size = 2000
    all_cves = []

    while True:
        params = {
            "startIndex": start,
            "resultsPerPage": page_size,
        }

        headers = {}
        if API_KEY:
            headers["apiKey"] = API_KEY

        r = requests.get(url, params=params, headers=headers, timeout=60)
        r.raise_for_status()
        data = r.json()

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            break
            
        #Only fetch 40000 entries
        if len(all_cves) >= 2000:
            break

        all_cves.extend(vulns)
        print(f"Fetched {len(all_cves)} CVEs...")

        start += page_size
        time.sleep(0.6)  # respect rate limits

    return all_cves

cves = fetch_all_cves()

#Write cve into a json file
with open("cves.json", "w", encoding="utf-8") as f:
    json.dump(cves, f, indent=2)
#print("TOTAL:", len(cves))
