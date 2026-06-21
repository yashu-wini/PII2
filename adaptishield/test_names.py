import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from pipeline import AdaptiShieldPipeline

pipeline = AdaptiShieldPipeline(use_transformer=False, use_spacy=True, use_context_verifier=True)

text = "bro call me at 9876543210 tomorrow and dont confuse it with my order id 9988776655 because last time support mixed both of them. I currently have 9876543210 followers on instagram and my gaming handle is yash_2004 while my insta id is tushar_3030 and discord username is noobmaster69. Apple launched a new iphone yesterday and Google announced Gemini updates while Narendra Modi visited Chennai and Sachin Tendulkar scored another century in a charity match. My employee Rahul Sharma PAN number is ABCDE1234F and Priya Mehta can be reached at 9988007766 while Arjun Reddy email is arjunreddy@gmail.com. Reach me on 9776600554 if the payment fails. Also my voter id is ABC1234567 and my driving license is KA01 12345678901."

result = pipeline.process_text(text)
print("Anonymized:", result["anonymized_text"])
for ent in result["entities"]:
    print(f"{ent['entity_type']} ({ent['original_value']}): valid={ent.get('context_valid', True)}, score={ent['confidence']}, level={ent['sensitivity_level']}, strategy={ent.get('strategy')}, anonymized_value={ent.get('anonymized_value')}")
