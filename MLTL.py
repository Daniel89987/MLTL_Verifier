import requests
import json
import re
import operator
import html
import re
import time

import gzip

from typing import List, Dict, Iterable, Any
from datetime import datetime, timedelta, timezone
from sentence_transformers import SentenceTransformer
import numpy as np

#Global variables
software_update_details = []

reddit_post_details = []

reddit_comment_details = []

cve_published = []

#all_comment_dates = []

#reddit_title_of_comments = []

positive_comments = []

positive_comment_dates = []

post_with_positive_comment_dates = []

model = SentenceTransformer("all-MiniLM-L6-v2")

CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
API_KEY = "cfc797f1-9c8d-4877-9c20-279b93e79b0b" 

topic = (
    "The text discusses a specific CVE in software, "
    "an operating system, a browser, firmware, or an application, including impact, "
    "attack methods, patches, CVEs, or security fixes."
)

cve_history_cache: Dict[str, List[Dict[str, Any]]] = {}



#Parse datetime of the created comments
def parse_created(ts: str) -> datetime:
	# "2025-09-26T19:28:09" -> naive datetime
	dt = datetime.fromisoformat(ts)
	# Assume UTC if no timezone is provided
	if dt.tzinfo is None:
		dt = dt.replace(tzinfo=timezone.utc)
	return dt.astimezone(timezone.utc)

#Fetch CVE change history
def fetch_cve_change_history(
    cve_id,
    retries: int = 5,
    backoff_seconds: float = 1.5,
) -> List[Dict[str, Any]]:
	"""
	Returns a list of change objects (each is the 'change' dict from NVD).
	NVD endpoint: /cvehistory/2.0?cveId=...
	"""
	cve_id = cve_id.upper()

	if cve_id in cve_history_cache:
		return cve_history_cache[cve_id]

	headers = {"apiKey": API_KEY}

	last_err = None
	for attempt in range(retries):
		try:
			r = requests.get(
			"https://services.nvd.nist.gov/rest/json/cvehistory/2.0",
			params={"cveId": cve_id},
			headers=headers,
			timeout=60,
			)

			# NVD sometimes rate-limits; retry nicely
			if r.status_code == 429:
				time.sleep(backoff_seconds * (attempt + 1))
				continue

			r.raise_for_status()
			data = r.json()

			# Per NVD docs, changes are in 'cveChanges' entries, each having a 'change' object. :contentReference[oaicite:2]{index=2}
			changes_wrapped = data.get("cveChanges", [])
			changes = []
			for item in changes_wrapped:
				change_obj = item.get("change")
				if change_obj:
					changes.append(change_obj)

			cve_history_cache[cve_id] = changes
			return changes

		except Exception as e:
			last_err = e
			time.sleep(backoff_seconds * (attempt + 1))

	# If it still fails, return empty
	print(f"WARNING: failed to fetch history for {cve_id}: {last_err}")
	cve_history_cache[cve_id] = []
	return []


#Format CVE change history
def format_cve_history(changes: List[Dict[str, Any]], max_events: int = 25) -> str:
	"""
	Turn NVD change objects into readable text.
	Each change has fields like: eventName, created, sourceIdentifier, details[]. :contentReference[oaicite:3]{index=3}
	"""
	if not changes:
		return "No change history returned.\n"

	# Sort newest first (created is ISO-ish)
	changes_sorted = sorted(changes, key=lambda c: c.get("created", ""), reverse=True)

	lines = []
	for i, ch in enumerate(changes_sorted[:max_events], start=1):
		cve_id = ch.get("cveId", "")
		event = ch.get("eventName", "")
		created = ch.get("created", "")
		source = ch.get("sourceIdentifier", "")
		change_id = ch.get("cveChangeId", "")

		lines.append(f"{i}. {created} | {event} | source={source} | changeId={change_id}")

		# details is typically a list of actions like Added/Changed/Removed with type + values. :contentReference[oaicite:4]{index=4}
		details = ch.get("details", []) or []
		for d in details[:10]:  # cap per event to keep output sane
			action = d.get("action", "")
			dtype = d.get("type", "")
			oldv = d.get("oldValue")
			newv = d.get("newValue")
			if oldv is None and newv is None:
				lines.append(f"   - {action} {dtype}")
			elif oldv is None:
				lines.append(f"   - {action} {dtype}: {newv}")
			else:
				lines.append(f"   - {action} {dtype}: {oldv} -> {newv}")

		if len(details) > 10:
			lines.append(f"   ... ({len(details) - 10} more detail items)")

	if len(changes_sorted) > max_events:
		lines.append(f"... ({len(changes_sorted) - max_events} more events not shown)")

	return "\n".join(lines) + "\n"

#Check if the CVE is newly registered
def is_new_cve_event(changes, comment_date_str):
	"""
	Returns True if the comment is posted after the CVE's change event is 'New CVE Received'
	"""
	if not changes:
		return False
	
	first_event = changes[0]
	if first_event.get("eventName", "") != "New CVE Received":
		return False

	comment_date = datetime.fromisoformat(comment_date_str)
	created_date = datetime.fromisoformat(first_event["created"])

	if comment_date <= created_date:
		return False

	# If there's only one event, the comment is after creation with no later status
	if len(changes) == 1:
		return True

	# Check that the comment came before the next status change
	next_event_date = datetime.fromisoformat(changes[1]["created"])
	return comment_date < next_event_date
	

#Fetch CVE data
def fetch_cve_published(cve_id: str, api_key: str | None = None) -> datetime | None:
	url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	params = {"cveId": cve_id}
	headers = {"apiKey": api_key} if api_key else {}

	r = requests.get(url, params=params, headers=headers, timeout=60)
	r.raise_for_status()
	data = r.json()

	vulns = data.get("vulnerabilities", [])
	if not vulns:
		return None

	cve = vulns[0].get("cve", {})
	published = cve.get("published")
	return parse_nvd_dt(published) if published else None

# Example cached map (avoid repeated API calls)
cve_published_cache: dict[str, datetime] = {}

def get_pub_date(cve_id: str, api_key: str | None = None) -> datetime | None:
	cve_id = cve_id.upper()
	if cve_id in cve_published_cache:
		return cve_published_cache[cve_id]
	pub = fetch_cve_published(cve_id, api_key=api_key)
	if pub:
		cve_published_cache[cve_id] = pub
	return pub
    

#Parsing CVE data
def parse_nvd_dt(s: str) -> datetime:
	# Handles "2025-01-10T15:23:10.123Z" and similar
	s = s.strip()
	if s.endswith("Z"):
		s = s[:-1] + "+00:00"
	dt = datetime.fromisoformat(s)
	if dt.tzinfo is None:
		dt = dt.replace(tzinfo=timezone.utc)
	return dt.astimezone(timezone.utc)

def iter_cves_from_json(path: str) -> Iterable[dict]:
	# cves.json = list of CVE objects
	with open(path, "r", encoding="utf-8") as f:
		data = json.load(f)

	if isinstance(data, list):
		yield from data
	elif isinstance(data, dict) and "vulnerabilities" in data:
		yield from data["vulnerabilities"]
	

def iter_cves_from_jsonl(path: str) -> Iterable[dict]:
	# cves.jsonl = one CVE object per line
	with open(path, "r", encoding="utf-8") as f:
		for line in f:
			line = line.strip()
			if line:
				yield json.loads(line)

def build_published_map(cve_iter: Iterable[Dict[str, Any]]) -> Dict[str, datetime]:
	"""
	Returns: {"CVE-YYYY-NNNN": published_datetime_utc}
	Works for NVD API v2.0 objects: item["cve"]["id"], item["cve"]["published"]
	"""
	out: Dict[str, datetime] = {}
	for item in cve_iter:
		cve = item.get("cve", {})
		cve_id = cve.get("id")
		published = cve.get("published")  # NVD v2.0 field

		if not cve_id or not published:
			continue

		out[cve_id.upper()] = parse_nvd_dt(published)

	return out

#Extract cve details from text
def extract_cves(text: str) -> List[str]:
	return [m.group(0).upper() for m in CVE_RX.finditer(text or "")]


#Parse date from the post created time
def parse_created(ts: str) -> datetime:
	dt = datetime.fromisoformat(ts)
	if dt.tzinfo is None:
		dt = dt.replace(tzinfo=timezone.utc)
	return dt.astimezone(timezone.utc)
	

#This function prints out the details of the registered CVEs in reddit comments.
def print_texts_within_delta(text, created_str, comment_dates, comment_link, redditId, source="Comment"):

	#for text, created_str in zip(texts, created_list):
	cves = extract_cves(text)
	#if not cves:
		#continue

	title_created_at = parse_created(created_str)
	comment_created_at = parse_created(comment_dates)

	for cve_id in cves:
		#pub = cve_published.get(cve_id)
		pub = get_pub_date(cve_id, api_key=API_KEY)
		#print("Final Stretch maybe, is this printing")
		#print(cve_id)
		#print(pub)
		if pub is None:
			continue

		comment_diff_days = (comment_created_at - pub).days
		post_diff_days = (title_created_at - pub).days
		if 0 <= comment_diff_days:# and comment_diff_days <= 10:
			#print("WE HAVE A MATCH")
			#print(text)
			with open("output1.txt", "a") as f:
				f.write(source + " with CVE: ")
				f.write(text)
				f.write("\n" + source + " is created on ")
				f.write(str(comment_created_at))
				f.write("\n")
				f.write("\nLink to " + source.lower() + ": ")
				f.write(comment_link)
				f.write("\n\nThis " + source.lower() + " is created ")
				f.write(str(comment_diff_days))
				f.write(" days after the CVE is registered\n")
				f.write("\nCVE registered date: ")
				f.write(str(pub))
				changes = fetch_cve_change_history(cve_id)#, api_key=API_KEY)
				history_text = format_cve_history(changes)

				#print("=== CVE CHANGE HISTORY ===")
				#print(history_text)
				f.write("\n\nCVE Change History:\n")
				f.write(history_text)
				f.write("\n\n")
				
				reddit_id_string = ""
				
				post_link = "https://releasetrain.io/api/reddit"
				api_link = "https://releasetrain.io/api/reddit/"
				
				if is_new_cve_event(changes, comment_dates):
					#BEGIN
					f.write("The above " + source.lower() + " is posted after the CVE is registered but before it was analyzed! The following link is the link to the " + source.lower() + " details:\n")
					match = re.search(r'/comments/([a-zA-Z0-9]+)/', comment_link)
					if match:
						#f.write(str(match.group(1)))
						reddit_id_string = str(match.group(1))
					else:
						reddit_id_string = redditId
					
					api_link = api_link + reddit_id_string
					
					print(api_link)
					f.write(api_link)
					f.write("\n\n")
					
					try:
						r = requests.get(api_link)
						r.raise_for_status()
					except requests.exceptions.HTTPError as e:
						print("Error getting api link")
					new_cve = {
						"cveId": cves,
						"commentText": text,
						"linkToComment": comment_link,
						"commentDate": str(comment_created_at),
						"cveChangeHistory": str(history_text)
					}
					
					#print(new_cve)

					payload = r.json()
					#posts = payload.get("data", [])
					
					payload["detectedCVEs"] = []
					payload["detectedCVEs"].append(new_cve)
					#END
					try:
						response = requests.put(post_link, json=payload, timeout=30)
						response.raise_for_status()
					except requests.exceptions.HTTPError as e:
						print(f"WARNING: Failed to PUT to API: {e}")
					#response = requests.put(post_link, json=payload, timeout=30)
					#response.raise_for_status()
					
			break


def cosine(a, b):
	a = a / np.linalg.norm(a)
	b = b / np.linalg.norm(b)
	return float(np.dot(a, b))

topic_emb = model.encode(topic)

def vuln_score(text: str) -> float:
	emb = model.encode(text or "")
	return cosine(emb, topic_emb)

#This function writes to the output1.txt file if it identifies a comment that has a potential CVE
def print_vuln_texts(strings, title, title_date, year, month, day, detailed_dates, link, redditId, threshold=0.35):
	text_embs = model.encode(strings)
	index = 0
	comment_found_positive = False

	for text, emb in zip(strings, text_embs):
		score = cosine(emb, topic_emb)
		if score >= threshold:
			#print(text)
			
			positive_comments.append(text)
			
			positive_comment_dates.append(detailed_dates)
			
			
			print_texts_within_delta(text, title_date, detailed_dates, link, redditId)
			
		index+=1
	"""
	if not comment_found_positive:
		f.write("None of the comments of this post are talking about CVEs\n\n")
	"""


#This function checks the post title for CVE mentions and processes them
def check_title_for_cves(title, title_date, post_link, redditId):
	"""
	Scans the post title for CVE identifiers. If found, treats the title
	as both the text and uses the post creation date for temporal verification.
	"""
	title_text = html.unescape(title)
	cves = extract_cves(title_text)
	if not cves:
		return
	
	#The title contains CVE mentions, run it through the vulnerability scoring
	score = vuln_score(title_text)
	if score >= 0.35:
		positive_comments.append(title_text)
		positive_comment_dates.append(title_date)
		#For titles, the comment date and the post date are the same
		print_texts_within_delta(title_text, title_date, title_date, post_link, redditId, source="Title")


#Parse the reddit data, if the post is in subreddit store the release dates into an array and return it
def reddit_posts(name, data):
	"""
	response = requests.get("https://releasetrain.io/api/reddit/query/positive")
	response = requests.get("https://releasetrain.io/api/reddit/query/cve?q=CVE-&limit=100")
	
	if response.status_code != 200:
		print(f"API returned status {response.status_code}: {response.text[:200]}")
		return []
	
	data = response.json()
	"""
	reddit_post_dates = []
	
	terms = ["unauthorized", "access", "account", "leak", "loss", "cve", "deletion", "privacy", "security", "permission", "breach", "declined"]
	
	#all_comments = time["comments"]
	for time in data["data"]:
		#print()
		#print(time)
		first_match = False
		found_sub = False
		
		#all_comments = time["comments"]
		
		if time["subreddit"].lower() == name:
			print(f"  Matched subreddit: {time['subreddit']} for name={name}")
			found_sub = True
			
			#Check the post title for CVE mentions
			post_permalink = time.get("url", "")
			
			
			check_title_for_cves(time["title"], time["created_utc"], post_permalink, time["redditId"])
			
			if "comments" in time:
				found_sub = False
				for comment_body in time["comments"]:
						#if word in comment_body["body"].lower() and first_match == False:
						reddit_post_dates.append(datetime.fromisoformat(time["created_utc"]).date())
						reddit_post_details.append(time)
						first_match = True
						#print(comment_body["created_utc"])
						
						#reddit_title_of_comments.append(time["title"])
						reddit_comment_details.append(comment_body)
						#print(comment_body)
						
						year = int(comment_body["created_utc"][0:4])
						month = int(comment_body["created_utc"][5:7])
						day = int(comment_body["created_utc"][8:10])
						
						#all_comment_dates.append(datetime(year, month, day).date())
						
						text = html.unescape(comment_body["body"])
						sentences = re.split(r'(?<=[.!?])\s+', text)
						
						matches = [s for s in sentences if any(k in s.lower() for k in terms)]
						#for s in matches:
							#reddit_comment_details.append(s)
							
							#print("-", s)
						print_vuln_texts(matches, time["title"], time["created_utc"], year, month, day, comment_body["created_utc"], comment_body["permalink"], time["redditId"])
						
						#print(sentences)
						#break
			#if "comments" in time:
				#print(len(time["comments"]))
	#print("returned reddit posts: ")
	#print(reddit_post_dates)
	return reddit_post_dates


#Main
if __name__ == "__main__":
	
	
	open("output1.txt", "w").close()
	#name_api = "https://releasetrain.io/api/c/os"
	name_api = "https://releasetrain.io/api/reddit/meta/subreddits"
	info = requests.get(name_api)
	
	response = requests.get("https://releasetrain.io/api/reddit/query/cve?q=CVE-&limit=200")
	all_data = response.json()
	
	
	with open("output1.txt", "a") as f:
	
		for name in info.json()["data"]:
			#Delay each iteration by 2 seconds to avoid overloading the server
			time.sleep(2)
			#name = "rust"
			print("Now finding matches for ")
			print(name)
			#f.write("Now finding matches for ")
			#f.write(name)
			#f.write("\n\n")
			
			#Ask the user to input the name of the software and delta value, which has to be
			#more than or equal to 0
			#name = str(input("Enter the name of the target software: ").lower())
			#pass_operator = operator.lt
			
			reddits = reddit_posts(name, all_data)
			
			
			if len(reddits) == 0:
				print("\nError, no matching CVE found in subreddit\n")
				#f.write("\nError, no matching subreddit found\n\n")
				
			else:
				using_global = False
				
				print("Results recorded, please check output text file for details")
