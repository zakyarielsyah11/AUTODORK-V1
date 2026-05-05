import hashlib

def content_hash(content):
    if not content:
        return ""
    return hashlib.md5(content.encode("utf-8", errors="ignore")).hexdigest()
