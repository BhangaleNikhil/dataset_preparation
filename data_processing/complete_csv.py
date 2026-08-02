import pandas as pd

df_1 = pd.read_csv(r"./data/699.csv",index_col=False)
df_2 = pd.read_csv(r"./data/1000.csv",index_col=False)
df_3 = pd.read_csv(r"./data/1194.csv",index_col=False)

df_final = pd.concat([df_1,df_2,df_3])
df_final.to_csv("./data/complete_cwe.csv",index=False)