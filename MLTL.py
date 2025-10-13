import requests
import json
import re
import operator
from typing import List, Dict
from datetime import datetime, timedelta

#Global variables
software_update_details = []

reddit_post_details = []

json_file = "alt_truth_table.json"

#grammars = ["G((update ∧ ◇[0,delta] reddit_post) → attack_vector)", "G((update ∧ ¬◇[0,delta] reddit_post) → missed_post)"]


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
	"""
	def normalize_symbols(self, input_str):
		normalized = input_str
		original_operators = {}

		for word, symbol in self.symbol_map.items():
			if word in input_str:
				normalized = normalized.replace(word, symbol)
			# Track what was originally used
			if word in ['and', 'or', 'not', 'implies', 'eventually', 'always', 'next', 'until']:
				original_operators[symbol] = word

		return normalized, original_operators
	"""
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
		"""Detect which logical operator was used (and/or)"""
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
	


#Parse the software data, store the release dates into an array and return it
def software_update_dates(name):
	url = "https://releasetrain.io/api/v/?q=" + name
	#response = requests.get("https://releasetrain.io/api/v/?q={name}")
	response = requests.get(url)
	data = response.json()["versions"]
	
	update_dates = []
	
	for time in data:
		#update_dates.append(time["versionReleaseDate"])
	
		year = int(time["versionReleaseDate"][0:4])
		month = int(time["versionReleaseDate"][4:6])
		day = int(time["versionReleaseDate"][6:8])
		
		update_dates.append(datetime(year, month, day).date())
		software_update_details.append(time)
	
	
	return update_dates

#Parse the reddit data, if the post is in subreddit store the release dates into an array and return it
def reddit_posts(name):
	response = requests.get("https://releasetrain.io/api/reddit")
	data = response.json()
	
	reddit_post_dates = []
	
	
	for time in data:
		if time["subreddit"].lower() == name:
			reddit_post_dates.append(datetime.fromisoformat(time["created_utc"]).date())
			#reddit_post_dates.append(datetime.fromisoformat(time["created_utc"]))
			reddit_post_details.append(time)
	#print(len(reddit_post_details))
	"""
	if len(reddit_post_dates) == 0:
		print("Error, no matching subreddit found")
		return False
	"""
	return reddit_post_dates
	


#Temporary function to deal with new datasets
def temp_reddit_posts(name):
	response = requests.get("https://releasetrain.io/api/reddit/by-subreddit?q=pandas&limit=10&page=1")
	data = response.json()
	
	reddit_post_dates = []
	
	print("wtf")
	for time in data["data"]:
		#print(time)
		if time["subreddit"].lower() == name:
			reddit_post_dates.append(datetime.fromisoformat(time["created_utc"]).date())
			#reddit_post_dates.append(datetime.fromisoformat(time["created_utc"]))
			reddit_post_details.append(time)
#print(len(reddit_post_details))
			print(reddit_post_dates)
	"""
	if len(reddit_post_dates) == 0:
		print("Error, no matching subreddit found")
		return False
	"""
	return reddit_post_dates
	

#Evaluate Truth Table case by case 
#TODO: Simplify this function
#TODO: Create truth table for missed communication
def verify_with_truth_table(actual_results, truth_table, delta, oper, formula):
	print(f"Verifying against {len(truth_table)} test cases...")

	# FIRST: Check if our ACTUAL DATA matches the truth table expectations
	actual_pattern = analyze_actual_pattern(actual_results)
	print(f"Actual data analysis:")
	print(f"  - Updates with matches: {actual_pattern['updates_with_matches']}")
	#print(f"  - Total matching posts: {actual_pattern['total_matching_posts']}")
	print(f"  - Has violations: {actual_pattern['has_violations']}")

	all_passed = True
	passed_count = 0

	for i, test_case in enumerate(truth_table):
		expected_result = test_case["expected_result"]
		test_timeline = test_case["timeline"]
		description = test_case.get("description", f"Test case {i+1}")

		# Evaluate this test case timeline
		actual_result = evaluate_test_case(test_timeline, delta, oper, formula)

		# CRITICAL FIX: Also check if this test case aligns with our REAL DATA pattern
		test_expects_violations = (expected_result == False)
		actual_has_violations = actual_pattern['has_violations']

		# The test case should be consistent with our real data
		theory_matches_reality = (test_expects_violations == actual_has_violations)

		if actual_result == expected_result and theory_matches_reality:
			print(f"Test {i+1}: {description} - PASS")
			print(f"   Theory matches reality: {theory_matches_reality}")
			passed_count += 1
		else:
			print(f"Test {i+1}: {description} - FAIL")
			print(f"   Expected: {expected_result}, Got: {actual_result}")
			print(f"   Theory matches reality: {theory_matches_reality}")

			if actual_result != expected_result:
				print(f"   Theoretical evaluation failed")
			if not theory_matches_reality:
				print(f"   Reality check failed: Test expects violations={test_expects_violations}, but actual data has violations={actual_has_violations}")
		    
			all_passed = False

	print(f"\nSummary: {passed_count}/{len(truth_table)} tests passed")

	if not all_passed:
		print("\nCRITICAL WARNING: Truth table doesn't match real data patterns!")
		
	else:
		print("All truth table tests passed!")

def analyze_actual_pattern(actual_results):
	"""
	Analyze what pattern our actual MLTL evaluation found
	"""
	updates_with_matches = 0
	#total_matching_posts = 0

	for result in actual_results:
		#print(result)
		if result['pattern_matched']:
			updates_with_matches += 1
			#total_matching_posts += len(result['matching_posts'])

	return {
		"updates_with_matches": updates_with_matches,
		#"total_matching_posts": total_matching_posts,
		"total_updates": len(actual_results),
		"has_violations": updates_with_matches > 0
	}


def evaluate_test_case(timeline, delta, oper, formula):
	
	#Evaluate: G((update ∧ ◇[0,delta] reddit_post) → attack_vector)
	
	violations = []

	#print(str(formula))
	
	if str(formula) == "attack_vect∨)":
		#print("original formula")
		for current_time, state in enumerate(timeline):
			if state.get("update", False):
				# Check if Reddit post appears within delta
				end_time = min(current_time + delta, len(timeline) - 1)
				reddit_appears = any(
					timeline[t].get("reddit_post", False) 
					for t in range(current_time, end_time + 1)
				)

				# Check implication: (update ∧ ◇reddit) → attack_vector
				if reddit_appears and not state.get("attack_vector", False):
					violations.append({
						"time": current_time,
						"reason": f"Update at t={current_time} led to Reddit post but no attack vector"
					})
	else:
		print("missed communication")
		for current_time, state in enumerate(timeline):
			if state.get("update", False):
				# Check if NO Reddit post appears within delta
				end_time = min(current_time + delta, len(timeline) - 1)
				reddit_appears = any(
					timeline[t].get("reddit_post", False) 
					for t in range(current_time, end_time + 1)
				)

			# Check implication: (update ∧ ¬◇reddit) → missed_post
			if not reddit_appears and not state.get("missed_post", False):
				violations.append({
					"time": current_time,
					"reason": f"Update at t={current_time} with no Reddit posts but no missed_post flag"
				})

	return len(violations) == 0  # True if no violations

"""
#Loads the truth table and evaluate it
def verify_with_truth_table(actual_results, truth_table, delta, oper, formula):
	print(f"Verifying against {len(truth_table)} test cases...")

	all_passed = True
	passed_count = 0

	for i, test_case in enumerate(truth_table):
		expected_result = test_case["expected_result"]
		test_timeline = test_case["timeline"]
		description = test_case.get("description", f"Test case {i+1}")

		# Evaluate this test case timeline
		actual_result = evaluate_test_case(test_timeline, delta, oper, formula)

		if actual_result == expected_result:
			print(f"Test {i+1}: {description} - PASS")
			passed_count += 1
		else:
			print(f"Test {i+1}: {description} - FAIL")
			print(f"   Expected: {expected_result}, Got: {actual_result}")
			all_passed = False

	print(f"\nSummary: {passed_count}/{len(truth_table)} tests passed")
	if all_passed:
		print("All truth table tests passed!")
	else:
		print("Some tests failed. Formula and the truth table don't match")
"""


#Calculate if a reddit post is made within *delta days after the linux update was released
def mltl_evaluate(software_update_dates, reddit_post_dates, name, delta, oper, formula):

	#Initialize the boolean to keep track of MLTL condition
	first_match = True
	
	#Initialize a list to verify it with the truth table later
	actual_results = []
	
	#Make a variable to keep track of updates affected
	updates_with_matches = 0
	
	#Variable to keep track of how many times an update is not discussed within delta days
	missed = 0
	#all_matching_posts = []
	
	#Brute force our way into checking if there is a reddit post that is made within 
	#*delta days of the update
	software_index = 0
	num_of_violations = 0
	#print(software_update_dates[0])
	times_matched = 0
	#reddit_index_that_was_previously_used = 0
	
	for software_day in software_update_dates:
		pattern_matched = False
		reddit_index = 0
		for reddit_day in reddit_post_dates:
			difference = (reddit_day - software_day).days
			if oper(int(difference), int(delta)) and int(difference) >= 0 and not pattern_matched and first_match:
				num_of_violations += 1
				pattern_matched = True
				first_match = False
				output = ""
				if oper == operator.lt:
					output = f"Pattern matched, most recent match: there is a reddit post {difference} day(s) after a(n) {name} update, details below"
				else:
					output = f"Violation! : there is a reddit post {difference} day(s) after a(n) {name} update, details below"
				#print("\nMLTL condition not met!")
				print(output)
				
				#Line separator in output
				print()
				print("Reddit post title:", reddit_post_details[reddit_index]["title"])
				
				print("Post date:", reddit_day)
				
				#Print a new line to separate the data
				print()
				
				print(name + " version:", software_update_details[software_index]["versionNumber"])
				print(name + " update date:", software_day)
				#break
			elif oper(int(difference), int(delta)) and int(difference) >= 0:
				#print("iteration")
				pattern_matched = True
				num_of_violations += 1
			
			reddit_index += 1
		
		software_index += 1
		if pattern_matched:
			updates_with_matches += 1
			#updates_with_matches.add(software_index)
			#all_matching_posts.extend(matching_posts_for_this_update)
		else:
			missed += 1
		
		#Recording result details
		actual_results.append({
			'update_index': software_index,
			'update_date': software_day,
			'pattern_matched': pattern_matched,
			#'matching_posts': matching_posts_for_update,
			'version': software_update_details[software_index]["versionNumber"]
		})
		
	total_updates = len(software_update_dates)
	total_reddit = len(reddit_post_dates)
	#updates_affected = len(updates_with_matches)
	
	output = f"Total reddit posts that matches the pattern found: {num_of_violations}\nNumber of updates affected: {updates_with_matches}\nTotal number of updates: {total_updates}\nTotal number of reddit posts: {total_reddit}"
	output_violation = f"For {missed} software updates, no Reddit discussion occurred within delta days"
	
	if formula == "missed_post)":
		print(output_violation)
	else:
		print(output)
			
	
	#Truth table verification
	print("\n" + "="*60)
	print("TRUTH TABLE VERIFICATION")
	print("="*60)
	with open(json_file, 'r') as file:
            truth_table = json.load(file)
	verify_with_truth_table(actual_results, truth_table["truth_table"], delta, oper, formula)
	
	return first_match



#Main
if __name__ == "__main__":
	
	#Display the MLTL grammar being used here
	#grammar_choice = mltl_input()
	#print("MLTL Formula Used: " + grammars[grammar_choice - 1] + "\n")
	
	parser = MLTLParser()
	#user_input = "(update and eventually[0,delta] reddit_post) implies missed_communication"
	user_input = input("Enter your formula: ")
	print("MLTL Formula Used: " + user_input + "\n")
	result = parser.parse_implication(user_input)
	print(result)
	print(result["conclusion"])
	print()
	
	#Ask the user to input the name of the software and delta value, which has to be
	#more than or equal to 0
	name = str(input("Enter the name of the target software: ").lower())
	
	delta = int(input("Enter the value for delta: "))
	
	while delta < 0:
		delta = int(input("Invalid input! Enter the value for delta: "))
		
	#Attack vector is found if there is a reddit post made within the *delta days after a 
	#linux update is released
	pass_operator = operator.lt
	
	if len(software_update_dates(name)) == 0:
		print("\nError, no dataset available")
		
	elif len(reddit_posts(name)) == 0:
		print("\nError, no matching subreddit found")
		
	else:
		#if mltl_evaluate(software_update_dates(name), reddit_posts(name), name, delta, operator.lt):
		"""
		if result["pattern"]["negated"] == False:
			print("Using less than")
			pass_operator = operator.lt
		"""
		if mltl_evaluate(software_update_dates(name), reddit_posts(name), name, delta, pass_operator, result["conclusion"]):
			print("\nNo Action Needed")
		else:
			print("\nPotential Action Needed!")
	
	
	
