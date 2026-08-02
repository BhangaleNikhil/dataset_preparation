import json
import pandas as pd

COUNT = 1

def cwe_description_mapper(cwe:list[str]):
        global COUNT
        cwe_data = pd.read_csv(r"./data/complete_cwe.csv",index_col=False)
        cwe_data["corec_cwe"] = cwe_data.apply(lambda x : "CWE-" + str(x["CWE-ID"]).strip(),axis=1)
        cwes = []
        if not cwe:
            return cwes
        else:
            for cwe_i in cwe:
                cwe_id_data = cwe_data[cwe_data["corec_cwe"] == cwe_i.strip()]
                if not cwe_id_data.empty:
                    cwes.append(json.dumps({
                        "cwe":"cwe_i",
                        "cwe_name":cwe_id_data.iloc[0]["Name"],
                        "cwe_desc":cwe_id_data.iloc[0]["Description"]
                    }))
                else:
                    return []
            print(COUNT)
            COUNT += 1 
            return cwes

def prepare_data(paired_file_path:str,benign_file_path:str,storage_path:str):
    data = []
    with open(paired_file_path,"r",encoding="utf-8") as file:
        for line in file:
            data.append(json.loads(line))

    df_raw = pd.DataFrame(data)
    df_vuln = df_raw[df_raw['target'] == 1].copy()
    df_fixed = df_raw[df_raw['target'] == 0].copy()

    paired_merged = pd.merge(
        df_vuln, 
        df_fixed, 
        on=['commit_id', 'file_name', 'cve', 'cve_desc'], 
        suffixes=('_vuln', '_fixed')
    )

    paired_df = pd.DataFrame({
        'file_name': paired_merged['file_name'],
        'cve': paired_merged['cve'],
        'description': paired_merged['cve_desc'],
        'before_code': paired_merged['func_vuln'],
        'after_code': paired_merged['func_fixed'],
        'cwe': paired_merged['cwe_vuln']
    })

    paired_df = paired_df[~paired_df.duplicated(subset=["file_name","cve","description","before_code","after_code"])]

    initial_paired_count = len(paired_df)
    paired_df = paired_df[
        (paired_df['before_code'].str.len() <= 20000) & 
        (paired_df['after_code'].str.len() <= 20000)
    ]

    removed_paired = initial_paired_count - len(paired_df)
    print(f"-> Removed {removed_paired} rows from paired dataset. (Remaining: {len(paired_df)})")


    paired_df["cwe_details"] = paired_df.apply(lambda x: cwe_description_mapper(x["cwe"]),axis=1)

    initial_paired_df_count = len(paired_df)
    
    paired_df = paired_df[paired_df["cwe_details"].str.len() != 0]

    removed_paired_df_count = initial_paired_df_count - len(paired_df)
    print(f"-> Removed {removed_paired_df_count} rows from final dataset. (Remaining: {len(paired_df)})")


    benign_data = []
    with open(benign_file_path,'r',encoding="utf-8") as file:
        for line in file:
            benign_data.append(json.loads(line))

    benign_raw = pd.DataFrame(benign_data)

    benign_raw = benign_raw[benign_raw['target'] == 0]

    benign_df = pd.DataFrame({
        'file_name': benign_raw['file_name'],
        'cve': benign_raw["cve"],
        'description': benign_raw["cve_desc"],
        'before_code': None,
        'after_code': benign_raw['func'],
        'cwe': None,
        "cwe_details":None
    })

    benign_df = benign_df[~benign_df.duplicated(subset=["file_name","cve","description","before_code","after_code"])]

    initial_benign_count = len(benign_df)
    benign_df = benign_df[benign_df['after_code'].str.len() <= 20000]
    removed_benign = initial_benign_count - len(benign_df)
    print(f"-> Removed {removed_benign} rows from benign dataset. (Remaining: {len(benign_df)})")

    benign_df = benign_df.head(len(paired_df))
    len(benign_df)
    final_df = pd.concat([paired_df, benign_df], ignore_index=True)

    final_df.to_parquet(storage_path,engine="fastparquet",index=False)


train_paired_path = r"./data/PrimeVul/primevul_train_paired.jsonl"
train_benign_path = r"./data/PrimeVul/primevul_train.jsonl"
train_storage = r"./data/train_dataset.parquet"

test_paired_path = r"./data/PrimeVul/primevul_test_paired.jsonl"
test_benign_path = r"./data/PrimeVul/primevul_test.jsonl"
test_storage = r"./data/test_dataset.parquet"


valid_paired_path = r"./data/PrimeVul/primevul_valid_paired.jsonl"
valid_benign_path = r"./data/PrimeVul/primevul_valid.jsonl"
valid_storage = r"./data/valid_dataset.parquet"

prepare_data(paired_file_path=train_paired_path,
             benign_file_path=train_benign_path,
             storage_path=train_storage)

prepare_data(paired_file_path=test_paired_path,
             benign_file_path=test_benign_path,
             storage_path=test_storage)

prepare_data(paired_file_path=valid_paired_path,
             benign_file_path=valid_benign_path,
             storage_path=valid_storage)