import pandas as pd
from get_before_and_after_method import get_before_and_after_method
import json, re, ast

# df = pd.read_csv(r".\data\cve_fixes_raw.csv").head(n=20)
df = pd.read_parquet(r".\data\cve_fixes_raw.parquet").head(n=20)

print(df.dtypes)

df["training_data"] = df.apply(lambda x:get_before_and_after_method(before_code=x["code_before"],after_code=x["code_after"],method_change=x["method_dict"],diff=json.loads(x["diff_parsed"])),axis=1)

print(df.dtypes)

df.to_csv(r".\data\cve_training_data_rig.csv")