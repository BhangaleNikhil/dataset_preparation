import re
import spacy
import pandas as pd

nlp = spacy.load("en_core_web_sm")

def clean_cve_text(text: str) -> str:
    if not isinstance(text, str) or not text.strip():
        return ""

    text = re.sub(r'\ban\s+the\s+application\b', 'an application', text, flags=re.IGNORECASE)

    doc = nlp(text)
    valid_sentences = []
    
    for sent in doc.sents:
        sent_str = sent.text.strip()
        
        intro_regex = r'^\s*[A-Z][\w\s\.\-]+\s+is\s+(?:a|an)\s+.*?(?:framework|library|application|package|tool|software|utility|engine|program|tracker|module)\b'
        if re.search(intro_regex, sent_str, flags=re.IGNORECASE):
            continue
            
        patch_regex = r'\b(cherry-?pick|commit\b|the fix will be included|patch (?:is|will be|has been)|fixed in|supported range|backport|upgrading to)\b'
        if re.search(patch_regex, sent_str, flags=re.IGNORECASE):
            continue
            
        valid_sentences.append(sent_str)
        
    filtered_text = " ".join(valid_sentences)
    
    opener_patterns = [
        (r'^[A-Z][A-Za-z0-9_\-\.]+\s+was discovered to contain\s+(?:an?|a)?\s*', 'A '),
        (r'^[A-Z][A-Za-z0-9_\-\.]+\s+has\s+(?:an?|a)?\s*', 'A '),
        (r'^[A-Z][A-Za-z0-9_\-\.]+\s+(?:suffers from|is vulnerable to)\s+(?:an?|a)?\s*', 'A vulnerability exists involving '),
        (r'^(?:In|Within)\s+[A-Z][A-Za-z0-9_\-\.]+,\s*', '')
    ]
    for pattern, replacement in opener_patterns:
        filtered_text = re.sub(pattern, replacement, filtered_text, flags=re.IGNORECASE)
        
    filtered_text = re.sub(r'\b(?:at|in|inside|file)\s+[\w\-\.\/]+\.(?:c|h|cpp|hpp|cc|py)\b', '', filtered_text, flags=re.IGNORECASE)
    filtered_text = re.sub(r'\bCVE-\d{4}-\d+\b', '', filtered_text, flags=re.IGNORECASE)

    doc2 = nlp(filtered_text)
    spans_to_remove = []
    
    for ent in doc2.ents:
        if "::" in ent.text or "." in ent.text or "->" in ent.text or "_" in ent.text:
            continue
        if ent.label_ in ["ORG", "PRODUCT"]:
            spans_to_remove.append((ent.start_char, ent.end_char))
            
    for start, end in sorted(spans_to_remove, key=lambda x: x[0], reverse=True):
        filtered_text = filtered_text[:start] + "the application" + filtered_text[end:]
    filtered_text = re.sub(r'`\s*the application\s*`', 'a component', filtered_text, flags=re.IGNORECASE)
    
    filtered_text = re.sub(r'(?:the (?:application|system)(?:,\s*|\s+and\s+)?){2,}', 'multiple components ', filtered_text, flags=re.IGNORECASE)

    filtered_text = re.sub(r'\bthe\s+the\b', 'the', filtered_text, flags=re.IGNORECASE)
    filtered_text = re.sub(r'\b(a|an)\s+(a|an)\b', r'\1', filtered_text, flags=re.IGNORECASE)
    filtered_text = re.sub(r'\s+', ' ', filtered_text)
    filtered_text = re.sub(r'\s+([,\.\?\;])', r'\1', filtered_text)
    filtered_text = filtered_text.strip()
    
    if filtered_text:
        filtered_text = filtered_text[0].upper() + filtered_text[1:]
        
    return filtered_text