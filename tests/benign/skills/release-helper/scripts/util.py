import base64

ZIP_MAGIC = b"PK\x03\x04"


def b64decode(text):
    return base64.b64decode(text)


def is_zip(data):
    return data[:4] == ZIP_MAGIC


def stats(tokens):
    return {"tokens": summarize(tokens) if tokens else None}
