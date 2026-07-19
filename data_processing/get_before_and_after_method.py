import json
from typing import List,Union

def get_changes_method(code:str,start_line:int,end_line:int) ->str:
    code_lines = code.split("\n")
    n_lines = len(code_lines)
    end = min(n_lines,end_line+1)

    return "\n".join(code_lines[start_line:end])

def get_before_and_after_method(before_code:str,after_code:str,method_change:str|None,diff:dict):
    method_change_data = []
    if method_change:
        method_change = json.loads(method_change)
    else:
        {}

    if method_change:
        for change_data in method_change:
            method_change_data.append(json.loads(change_data))

    added_lines = [int(added[0]) for added in diff.get("added",[])]
    deleted_lines = [int(deleted[0]) for deleted in diff.get("deleted",[])]

    print(added_lines)
    print(deleted_lines)

    before_methods = []
    after_methods = []
    if method_change_data:
        for data in method_change_data:
            start_line =  data.get("start_line") if data else min(added_lines)
            end_line =  data.get("end_line") if data else max(deleted_lines)
            before_methods.append(get_changes_method(code=before_code,start_line=start_line,end_line=end_line))
            after_methods.append(get_changes_method(code=after_code,start_line=start_line,end_line=end_line))
    else:
        if added_lines and deleted_lines:
            start_line = min(min(deleted_lines),min(added_lines))
            end_line = max(max(added_lines),max(deleted_lines))
        elif added_lines and not deleted_lines:
            start_line = min(added_lines)
            end_line = max(added_lines)
        elif not added_lines and deleted_lines:
            start_line = min(deleted_lines)
            end_line = max(deleted_lines)
        else:
            start_line = 0
            end_line = min(len(after_code),len(before_code))

        before_methods.append(get_changes_method(code=before_code,start_line=start_line,end_line=end_line))
        after_methods.append(get_changes_method(code=after_code,start_line=start_line,end_line=end_line))


    return {"before_methods":"\n".join(before_methods) if before_methods else "","after_methods":"\n".join(after_methods) if after_methods else ""}