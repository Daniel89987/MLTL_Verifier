import requests
import json
import re
import operator
import html
import re

import gzip

from typing import List, Dict
from datetime import datetime, timedelta, timezone
from sentence_transformers import SentenceTransformer
import numpy as np

#Global variables
software_update_details = []

reddit_post_details = []

reddit_comment_details = []

#all_comment_dates = []

#reddit_title_of_comments = []

positive_comments = []

positive_comment_dates = []

model = SentenceTransformer("all-MiniLM-L6-v2")

CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

topic = (
    "The text discusses a security vulnerability, exploit, or weakness in software, "
    "an operating system, a browser, firmware, or an application, including impact, "
    "attack methods, patches, CVEs, or security fixes."
)

#grammars = ["G((update ∧ ◇[0,delta] reddit_post) → attack_vector)", "G((update ∧ ¬◇[0,delta] reddit_post) → missed_post)"]

"""
class MLTLParser:
	def __init__(self):
		self.symbol_map = {
			'and': '∧', 'AND': '∧', '&': '∧',
			'or': '∨', 'OR': '∨', '|': '∨',
			'not': '¬', 'NOT': '¬', '!': '¬',
			'implies': '→', 'IMPLIES': '→', '->': '→',
			'eventually': '◇', 'EVENTUALLY': '◇', 'F': '◇',
			'always': '□', 'ALWAYS': '□', 'G': '□',
			'next': 'X', 'NEXT': 'X',
			'until': 'U', 'UNTIL': 'U'
		}
		# Reverse map for detecting original operators
		self.reverse_map = {v: k for k, v in self.symbol_map.items()}
	
	def normalize_symbols(self, input_str):
		normalized = input_str
		original_operators = {}

		for word, symbol in self.symbol_map.items():
			if word in input_str and word != 'G':  # Don't replace 'G'
				normalized = normalized.replace(word, symbol)
				original_operators[symbol] = word
			# Special case: if user used 'G', track it separately
			if word == 'G' and 'G' in input_str:
				original_operators['□'] = 'G'  # Map the symbol back to 'G'

		return normalized, original_operators

	def parse_implication(self, user_input):
		# Step 1: Normalize and track original operators
		normalized, original_ops = self.normalize_symbols(user_input)

		# Step 2: Split on implication
		if "→" not in normalized:
			raise ValueError("Missing implication operator")

		left_side, conclusion = normalized.split("→", 1)
		conclusion = conclusion.strip()

		# Step 3: Parse left side pattern
		left_side = left_side.strip()
		if left_side.startswith('(') and left_side.endswith(')'):
			left_side = left_side[1:-1].strip()

		pattern_info = self.parse_temporal_pattern(left_side, original_ops)

		# Add logical operator information
		logical_operator = self.detect_logical_operator(left_side, original_ops)

		return {
			'pattern': pattern_info,
			'conclusion': conclusion,
			'logical_operator': logical_operator,
			'original_operators': original_ops,
			'original_input': user_input,
			'normalized_input': normalized
		}
    
	def detect_logical_operator(self, pattern_str, original_ops):
		#Detect which logical operator was used (and/or)
		if '∧' in pattern_str and '∧' in original_ops:
			return original_ops['∧']  # 'and'
		elif '∨' in pattern_str and '∨' in original_ops:
			return original_ops['∨']  # 'or'
		else:
			return 'implicit_and'  # Default for single propositions
    
	def parse_temporal_pattern(self, pattern_str, original_ops):
		# Handle negation
		has_negation = "¬" in pattern_str
		negation_original = original_ops.get('¬', 'not') if has_negation else None

		if has_negation:
			pattern_str = pattern_str.replace("¬", "").strip()

		# Parse temporal operator with bounds
		temporal_match = re.search(r'([GF◇□XU])\[(\d+),(\w+)\]', pattern_str)
		if not temporal_match:
			raise ValueError("Missing temporal operator with bounds")

		operator, lower_bound, upper_bound = temporal_match.groups()
		operator_original = original_ops.get(operator, operator)  # Get original word or keep symbol

		# Extract propositions
		parts = pattern_str.split(operator + f"[{lower_bound},{upper_bound}]")
		left_prop = parts[0].strip()
		right_prop = parts[1].strip()

		# Clean up logical operators but track what was removed
		original_logical_op = None
		if "∧" in left_prop:
			original_logical_op = original_ops.get('∧', 'and')
			left_prop = left_prop.replace("∧", "").strip()
		elif "∨" in left_prop:
			original_logical_op = original_ops.get('∨', 'or') 
			left_prop = left_prop.replace("∨", "").strip()

		return {
			'left_proposition': left_prop,
			'operator': operator,
			'operator_original': operator_original,  # New: original temporal operator word
			'negated': has_negation,
			'negation_original': negation_original,  # New: original negation word
			'logical_operator_original': original_logical_op,  # New: original logical operator
			'lower_bound': lower_bound,
			'upper_bound': upper_bound,
			'right_proposition': right_prop
		}
	
"""

#Parse datetime of the created comments
def parse_created(ts: str) -> datetime:
	# "2025-09-26T19:28:09" -> naive datetime
	dt = datetime.fromisoformat(ts)
	# Assume UTC if no timezone is provided
	if dt.tzinfo is None:
		dt = dt.replace(tzinfo=timezone.utc)
	return dt.astimezone(timezone.utc)

#Parsing CVE data
def parse_nvd_datetime(s: str) -> datetime:
	# NVD usually uses e.g. "2025-01-10T15:23Z" or with milliseconds "2025-01-10T15:23:10.123Z"
	s = s.strip()
	if s.endswith("Z"):
		s = s[:-1] + "+00:00"
	return datetime.fromisoformat(s)

def load_cve_published_map(nvd_json_gz_path: str) -> Dict[str, datetime]:
	"""
	Returns: { "CVE-YYYY-NNNN": published_datetime_utc }
	"""
	with gzip.open(nvd_json_gz_path, "rt", encoding="utf-8") as f:
		data = json.load(f)

	out: Dict[str, datetime] = {}
	for item in data.get("CVE_Items", []):
		cve_id = item["cve"]["CVE_data_meta"]["ID"]
		published = parse_nvd_datetime(item["publishedDate"]).astimezone(timezone.utc)
		out[cve_id] = published
	return out

def extract_cves(text: str) -> List[str]:
	# normalize to uppercase
	return [m.group(0).upper() for m in CVE_RX.finditer(text or "")]
	

##TODO:Nearly there, need to figure out how to compare the comments with the registered CVEs
def print_strings_within_delta(
    items: List[str],
    item_dates: List[str],
    cve_published: Dict[str, datetime],):
    #delta_days: int,
#):
	#for item in items:
	#print(len(items))
	#print("\n")
	#print(len(item_dates))
	for text, created_str in zip(items, item_dates):
		#text = item.get("text", "")
		#print("loop entered")
		created_at = parse_created(created_str)
		"""
		if not isinstance(created_at, datetime):
			continue
		if created_at.tzinfo is None:
			created_at = created_at.replace(tzinfo=timezone.utc)
		"""		
		created_at = created_at.astimezone(timezone.utc)
		
		cves_in_text = extract_cves(text)
		
		if not cves_in_text:
			continue
		for cve_id in cves_in_text:
			#print("Analyzing CVE dates")
			pub = cve_published.get(cve_id)
			#pub = cve_published.get("CVE-2018-15899")
			print(cves_in_text)
			print(text)
			if pub is None:
			# CVE not in this feed file/year; you can load more feeds or skip
				continue
			diff_days = (created_at - pub).days
			#print("we are at here")
			if 0 <= diff_days <= delta_days:
				# Print once per string (stop after first match)
				print(text)
				break


def cosine(a, b):
	a = a / np.linalg.norm(a)
	b = b / np.linalg.norm(b)
	return float(np.dot(a, b))

topic_emb = model.encode(topic)

def vuln_score(text: str) -> float:
	emb = model.encode(text or "")
	return cosine(emb, topic_emb)
"""
def is_vuln_related(text: str, threshold: float = 0.35) -> bool:
	return vuln_score(text) >= threshold
"""

def print_vuln_texts(strings, title, title_date, year, month, day, detailed_dates, threshold=0.35):
	text_embs = model.encode(strings)
	index = 0
	with open("output.txt", "a") as f:
		f.write("Post Title: ")
		f.write(title)
		f.write("\n")
		f.write("Post Created: ")
		f.write(title_date)
		f.write("\n")
		
		comment_found_positive = False

		for text, emb in zip(strings, text_embs):
			score = cosine(emb, topic_emb)
			if score >= threshold:
				#print(text)
				
				positive_comments.append(text)
				#for details in reddit_comment_details:
				#if text == reddit_comment_details[index]["body"]:
					#if text == details["body"]:
						#positive_comments.append(reddit_comment_details[index])
				#print(text)
				#print(" THIS IS THE COMMENT BODY WE ARE COMPARING TO: ")
				#print(reddit_comment_details[index]["body"])
				#print(index)
				comment_found_positive = True
				f.write("Comment: ")
				f.write(text)
				f.write("\n")
				f.write("Comment Created (UTC, in mm/dd/yyyy): ")
				f.write(str(month))
				f.write("/")
				f.write(str(day))
				f.write("/")
				f.write(str(year))
				f.write("\n")
				f.write("\n")
				positive_comment_dates.append(detailed_dates)
				
			index+=1
		if not comment_found_positive:
			f.write("None of the comments of this post are talking about CVEs\n\n")

#Parse the software data, store the release dates into an array and return it
def software_update_dates(name):
	url = "https://releasetrain.io/api/v/?q=" + name
	response = requests.get(url)
	data = response.json()["versions"]
	
	update_dates = []
	
	for time in data:
	
		year = int(time["versionReleaseDate"][0:4])
		month = int(time["versionReleaseDate"][4:6])
		day = int(time["versionReleaseDate"][6:8])
		#print(time["isCve"])
		#print(time)
		if "isCve" in time and time["isCve"] == False:
			update_dates.append(datetime(year, month, day).date())
			software_update_details.append(time)
	
	
	return update_dates

#Parse the reddit data, if the post is in subreddit store the release dates into an array and return it
"""
def reddit_posts(name):
	#response = requests.get("https://releasetrain.io/api/reddit/query/positive")
	response = requests.get("https://releasetrain.io/api/reddit/query/cve?q=CVE-&commentsOnly=true%22")
	terms = ["unauthorized", "access", "account", "leak", "loss", "cve", "deletion", "privacy", "security", "permission", "breach", "declined"]
	data = response.json()
	
	reddit_post_dates = []
	
	
	for time in data["data"]:
		#print()
		#print(time)
		first_match = False
		if time["subreddit"].lower() == name:
			if "comments" in time:
				for word in terms:
					for comment_body in time["comments"]:
						if word in comment_body["body"].lower() and first_match == False:
							reddit_post_dates.append(datetime.fromisoformat(time["created_utc"]).date())
							reddit_post_details.append(time)
							first_match = True
							print(comment_body["created_utc"])
							
							#reddit_title_of_comments.append(time["title"])
							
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
							print_vuln_texts(matches)
							#print(sentences)
							break
			#if "comments" in time:
				#print(len(time["comments"]))
	return reddit_post_dates
	"""
def reddit_posts(name):
	#response = requests.get("https://releasetrain.io/api/reddit/query/positive")
	response = requests.get("https://releasetrain.io/api/reddit/query/cve?q=CVE-&commentsOnly=true%22")
	terms = ["unauthorized", "access", "account", "leak", "loss", "cve", "deletion", "privacy", "security", "permission", "breach", "declined"]
	data = response.json()
	
	reddit_post_dates = []
	
	
	for time in data["data"]:
		#print()
		#print(time)
		first_match = False
		if time["subreddit"].lower() == name:
			if "comments" in time:
				for word in terms:
					for comment_body in time["comments"]:
						if word in comment_body["body"].lower() and first_match == False:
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
							print_vuln_texts(matches, time["title"], time["created_utc"], year, month, day, comment_body["created_utc"])
							#print(sentences)
							break
			#if "comments" in time:
				#print(len(time["comments"]))
	return reddit_post_dates
"""
#This function will parse the reddit data, checking if the post is about the recent update
def isAboutLatestUpdate():
	terms = ["latest", "recent", "update", "updating", "just updated"]
	count = 0
	#print(len(reddit_post_details))
	for title in reddit_post_details:
		for word in terms:
			if word in title["title"].lower():
				count += 1
				break
	return count

#This function will parse the reddit data, checking if the post is about the CVE update
def isAboutCVE():
	terms = ["unauthorized", "access", "account", "leak", "loss", "cve", "deletion", "privacy", "security", "permission", "breach", "declined"]
	count = 0
	for title in reddit_post_details:
		for word in terms:
			if word in title["title"].lower():
			#if word in title["comment"].lower():
				count += 1
				#print(title["comments"]["body"])
				break
	return count
	
"""
"""
#Calculate if a reddit post is made within *delta days after the linux update was released
def mltl_evaluate(software_update_dates, reddit_post_dates, name, delta, oper, formula, using_global):

	#Initialize the boolean to keep track of MLTL condition
	first_match = True
	
	#Make a variable to keep track of updates affected
	updates_with_matches = 0
	
	#Variable to keep track of how many times an update is not discussed within delta days
	
	
	#Brute force our way into checking if there is a reddit post that is made within 
	#*delta days of the update
	software_index = 0
	num_of_violations = 0
	
	times_matched = 0
	
	global_reddit_index = 0
	
	for software_day in software_update_dates:
		pattern_matched = False
		reddit_index = 0
		for reddit_day in reddit_post_dates:
			difference = (reddit_day - software_day).days
			
			if oper(int(difference), int(delta)) and int(difference) >= 0 and not pattern_matched and first_match:
				
				first_match = False
				output = ""
				if "attack_vec" in str(formula):
					num_of_violations += 1
					pattern_matched = True
					output = f"Pattern matched, most recent match: there is a reddit post {difference} day(s) after a(n) {name} update, details below"
				else:
					output = f"Violation! There is a reddit post {difference} day(s) after a(n) {name} update, details below"
				#print("\nMLTL condition not met!")
				print(output)
				
				#Line separator in output
				print()
				global_reddit_index = reddit_index
				print("Reddit post title:", reddit_post_details[reddit_index]["title"])
				
				print("Post date:", reddit_day)
				
				#Print a new line to separate the data
				print()
				
				print(name + " version:", software_update_details[software_index]["versionNumber"])
				print(name + " update date:", software_day)
				if not using_global:
					break
			elif oper(int(difference), int(delta)) and int(difference) >= 0:
				
				pattern_matched = True
				if "attack_vec" in str(formula):
					num_of_violations += 1
			
			reddit_index += 1
		
		software_index += 1
		if "missed_post" in str(formula) and pattern_matched == False:
			#print("Testing")
			pattern_matched = True
			num_of_violations += 1
		if pattern_matched:
			updates_with_matches += 1
			
	total_updates = len(software_update_dates)
	total_reddit = len(reddit_post_dates)
	
	#aboutLatest = isAboutLatestUpdate()
	#aboutCVE = isAboutCVE()
	#latestPercent = float(aboutLatest) / float(total_reddit) * 100.0
	#CVEPercent = float(aboutCVE) / float(total_reddit) * 100.0
	#updates_affected = len(updates_with_matches)
	
	#output = f"Number of times the pattern is matched: {num_of_violations}\nNumber of updates affected: {updates_with_matches}\nTotal number of updates: {total_updates}\nTotal number of reddit posts: {total_reddit}\n\nTotal number of reddit posts about the latest update: {aboutLatest}\nTotal number of reddit posts about CVE: {aboutCVE}\nIn other words\n{latestPercent}% of reddit posts are discussing the latest updates\n{CVEPercent}% of reddit posts are discussing the CVE updates"
	
	output_violation = f"For {num_of_violations} software updates, no Reddit discussion occurred within delta days"
	
	if formula == "missed_post)" and using_global:
		print(output_violation)
		#print(total_updates)
	elif using_global:
		#print(output)
		print("The following comments in the post are discussing potential security problems:\n")
		for comment in positive_comments:
			#if comment in reddit_post_details[reddit_index]["title"]: 
			print(comment)
			for comment_body in reddit_post_details[global_reddit_index]["comments"]:
				if comment_body["body"] == comment:
					print(comment)
				#print("first")
				#print(comment_body["body"].lower())
				#print("\n")
				#print("should equal to second, maybe: ")
				#print(comment)
		#print(len(all_comment_dates))
		#print(len(reddit_title_of_comments))
	
	
	return first_match
"""


#Main
if __name__ == "__main__":
	
	#Display the MLTL grammar being used here
	#grammar_choice = mltl_input()
	#print("MLTL Formula Used: " + grammars[grammar_choice - 1] + "\n")
	
	#parser = MLTLParser()
	#user_input = "(update and eventually[0,delta] reddit_post) implies missed_communication"
	#user_input = input("Enter your formula: ")
	#print("MLTL Formula Used: " + user_input + "\n")
	#result = parser.parse_implication(user_input)
	#print(result)
	#print(result["conclusion"])
	#print(result["original_operators"]["□"])
	#print()
	open("output.txt", "w").close()

	#Ask the user to input the name of the software and delta value, which has to be
	#more than or equal to 0
	name = str(input("Enter the name of the target software: ").lower())
	
	#delta = int(input("Enter the value for delta: "))
	
	#while delta < 0:
		#delta = int(input("Invalid input! Enter the value for delta: "))
		
	#Attack vector is found if there is a reddit post made within the *delta days after a 
	#linux update is released
	pass_operator = operator.lt
	
	reddits = reddit_posts(name)
	
	#print(reddit_comment_details)
	#for listing in positive_comments:
		#print(listing["body"])
	
	if len(software_update_dates(name)) == 0:
		print("\nError, no dataset available")
		
	elif len(reddits) == 0:
		print("\nError, no matching subreddit found")
		
	else:
		using_global = False
		cve_published = load_cve_published_map("nvdcve-2.0-modified.json.gz")
		print_strings_within_delta(positive_comments, positive_comment_dates, cve_published)#, delta)
		print("Results recorded, please check output.txt for details")
		#if "□" in result["original_operators"]:
			#using_global = True
		
		"""if mltl_evaluate(software_update_dates(name), reddits, name, delta, pass_operator, result["conclusion"], using_global):
			print("\nNo Action Needed")
		else:
			print("\nPotential Action Needed!")"""
	
	
	
