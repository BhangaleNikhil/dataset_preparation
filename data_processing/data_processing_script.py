import pandas as pd
import sqlite3 as sq
import json

query_fc_fx_1 = """
SELECT * FROM file_change fc
JOIN fixes fx USING(hash)
WHERE fc.filename LIKE '%.py'
AND fc.filename NOT LIKE '%test%'
AND fx.score == 1337
"""

conn = sq.Connection(database=r"E:\cvefixes.db")
df_fc_fx_1 = pd.read_sql(sql=query_fc_fx_1,con=conn)

limit = 8500-len(df_fc_fx_1)

query_fc_fx_2 = """
SELECT * FROM file_change fc
JOIN fixes fx USING(hash)
WHERE fc.filename LIKE '%.py'
AND fc.filename NOT LIKE '%test%'
AND fx.score != 1337 LIMIT {limit}
""".format(limit=limit)

df_fc_fx_2 = pd.read_sql(sql=query_fc_fx_2,con=conn)

df_fc_fx_ds1 = pd.concat([df_fc_fx_1,df_fc_fx_2])

query_cve_cwe = """
SELECT * FROM cwe_classification cwec
JOIN cwe USING(cwe_id)
"""

df_cve_cwe = pd.read_sql(sql=query_cve_cwe,con=conn)

def convert_list_str_to_str_list_json(lst):
    new_lst = []
    for i in lst:
        new_lst.append(json.loads(i))
    return json.dumps(new_lst)

df_cve_cwe['cwe_dict'] = df_cve_cwe.apply(lambda x: json.dumps({"cwe_id":str(x["cwe_id"]),"cwe_description": str(x["description"]),"cwe_name":str(x["cwe_name"])}), axis=1)
result_cve_cwe = df_cve_cwe.groupby("cve_id")["cwe_dict"].apply(list)
result_cve_cwe = result_cve_cwe.apply(lambda x:list(set(x)))
result_cve_cwe = result_cve_cwe.apply(lambda x:convert_list_str_to_str_list_json(x))

consolidated_cwe = result_cve_cwe.reset_index()

df_cve = pd.read_sql(sql="SELECT * FROM cve",con=conn)

df_cve_and_cwe_dict = pd.merge(left=df_cve,right=consolidated_cwe,how="left",on="cve_id")

df_final_ds1 = pd.merge(left=df_fc_fx_ds1,right=df_cve_and_cwe_dict,how="left",on="cve_id")

query_fc_fx_neg = """
SELECT * FROM file_change fc
JOIN fixes fx USING(hash)
WHERE fc.filename LIKE '%.py'
AND fc.filename NOT LIKE '%test%'
"""

conn_neg = sq.Connection(database=r"D:\CVEfixes.db")
df_fc_fx_neg = pd.read_sql(sql=query_fc_fx_neg,con= conn_neg)

query_cve_cwe_neg = """
SELECT * FROM cwe_classification cwec
JOIN cwe USING(cwe_id)
"""

df_cve_cwe_neg = pd.read_sql(sql=query_cve_cwe_neg,con=conn_neg)

df_cve_cwe_neg['cwe_dict'] = df_cve_cwe_neg.apply(lambda x: json.dumps({"cwe_id":str(x["cwe_id"]),"cwe_description": str(x["cwe_description"]),"cwe_name":str(x["cwe_name"])}), axis=1)
result_cve_cwe_neg = df_cve_cwe_neg.groupby("cve_id")["cwe_dict"].apply(list)
result_cve_cwe_neg = result_cve_cwe_neg.apply(lambda x:list(set(x)))
result_cve_cwe_neg = result_cve_cwe_neg.apply(lambda x:convert_list_str_to_str_list_json(x))

consolidated_cwe_neg = result_cve_cwe_neg.reset_index()

df_cve_neg = pd.read_sql(sql="SELECT * FROM cve",con=conn_neg)

df_cve_and_cwe_dict_neg = pd.merge(left=df_cve_neg,right=consolidated_cwe_neg,how="left",on="cve_id")

df_final_neg = pd.merge(left=df_fc_fx_neg,right=df_cve_and_cwe_dict_neg,how="left",on="cve_id")

df_final = pd.concat([df_final_ds1,df_final_neg])

df_final = df_final.drop(columns=[
    'complexity',
    'token_count', 'extraction_status', 'published_date', 'last_modified_date',
    'cvss2_vector_string', 'cvss2_authentication',
    'cvss2_confidentiality_impact', 'cvss2_integrity_impact',
    'cvss2_availability_impact', 'cvss2_base_score', 'cvss3_vector_string',
    'cvss3_attack_vector', 'cvss3_attack_complexity',
    'cvss3_privileges_required', 'cvss3_user_interaction', 'cvss3_scope',
    'cvss3_confidentiality_impact', 'cvss3_integrity_impact',
    'cvss3_availability_impact', 'cvss3_base_score', 'cvss3_base_severity',
    'cvss2_exploitability_score', 'cvss2_impact_score',
    'cvss3_exploitability_score', 'cvss3_impact_score', 'reference_json',
    'weakness_json', 'configurations_json', 'cvss2_access_vector',
    'cvss2_access_complexity', 'cvss4_vector_string', 'cvss4_attack_vector',
    'cvss4_attack_complexity', 'cvss4_attack_requirements',
    'cvss4_privileges_required', 'cvss4_user_interaction',
    'cvss4_vuln_confidentiality_impact', 'cvss4_vuln_integrity_impact',
    'cvss4_vuln_availability_impact', 'cvss4_sub_confidentiality_impact',
    'cvss4_sub_integrity_impact', 'cvss4_sub_availability_impact',
    'cvss4_base_score', 'cvss4_base_severity', 'nodes','problemtype_json'
])

df_method_change_1 = pd.read_sql(sql="SELECT * FROM method_change",con=conn)

df_method_change_neg = pd.read_sql(sql="SELECT * FROM method_change",con=conn_neg)

df_method_change = pd.concat([df_method_change_1,df_method_change_neg])

df_method_change.columns

df_method_change["method_dict"] = df_method_change.apply(lambda x:json.dumps({
    "method_change_id":x["method_change_id"],
    "name":x["name"],
    "signature":x["signature"],
    "start_line":x["start_line"],
    "end_line":x["end_line"],
    "code":x["code"],
    "before_change":x["before_change"]
}),axis=1)

result_method_change_dict = df_method_change.groupby("file_change_id")["method_dict"].apply(list)
df_method_change_dict = result_method_change_dict.reset_index()

df_final_new = pd.merge(left=df_final,right=df_method_change_dict,on="file_change_id",how="left")

df_final_new.to_parquet(path="data/cve_fixes_raw.paraquet",engine="fastparquet",index=False)