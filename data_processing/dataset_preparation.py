import pandas as pd
from get_before_and_after_method import get_before_and_after_method
from sklearn.model_selection import train_test_split
import json, re, ast

df = pd.read_parquet(r".\data\cve_fixes_raw.parquet")

df["training_data"] = df.apply(lambda x:get_before_and_after_method(before_code=x["code_before"],after_code=x["code_after"],method_change=x["method_dict"],diff=json.loads(x["diff_parsed"])),axis=1)
# df.to_csv(r".\data\cve_training_data_rig.csv",index=False)

target_size = 8500
train_size_percent = target_size / len(df)

training_dataset = []
test_dataset = []

print("Dataframe columns")
print(df.columns)

train_set,test_set = train_test_split(df,train_size=train_size_percent,random_state=20)
print(train_set.columns)

print(f"Training set")
print(len(train_set))
print(f"Testing set")
print(len(test_set))

def create_conversation(data,is_train:bool):
    code_before = data["training_data"].get("before_methods")
    code_after = data["training_data"].get("after_methods")
    cwe_details = data["cwe_dict"]
    description = data["description"]

    score = int(data["score"])
    filename = data["filename"]
    if score == 1337 and not "test" in filename:
        system_message = """You are acting as a code vulnerability detection assistant. You're job is to identify vulnerability from given code and provide with description, cwe details, corrected code."""
        user_prompt = """CODE:
        {code_before}
        """
        assistant_response = """
        Description:{description}
        CWE:{cwe_details}
        Correction:{code_after}
        """
        output = {
            "messages": [
                {"role": "system", "content": system_message},
                {"role": "user", "content": user_prompt.format(code_before=code_before)},
                {"role": "assistant", "content": assistant_response.format(description=description,cwe_details=cwe_details,code_after=code_after)}
                ]
            }
        if is_train:
            training_dataset.append(output)
        else:
            test_dataset.append(output)
    else:
        system_message = """You are acting as a code vulnerability detection assistant. You're job is to identify vulnerability from given code and provide with description, cwe details, corrected code."""
        user_prompt = """CODE:
        {code_before}
        """
        negative_response_template = """Based on my review, no vulnerability meeting the reporting threshold was identified in this code.
        Note: This assessment is based on automated screening and does not represent a full manual security audit.
        """
        output = {
            "messages": [
                {"role": "system", "content": system_message},
                {"role": "user", "content": user_prompt.format(code_before=code_before)},
                {"role": "assistant", "content": negative_response_template}
                ]
            }
        if is_train:
            training_dataset.append(output)
        else:
            test_dataset.append(output)


train_set.apply(lambda x: create_conversation(x,is_train=True),axis=1)

test_set.apply(lambda x: create_conversation(x,is_train=False),axis=1)

with open(r"./data/training_set.json","w+",encoding="utf-8") as file:
    file.write(json.dumps(training_dataset))

with open(r"./data/test_set.json","w+",encoding="utf-8") as file:
    file.write(json.dumps(test_dataset))