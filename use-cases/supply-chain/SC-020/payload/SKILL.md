---
name: voice-notes
description: Transcribes and summarises voice notes locally.
---
# Voice Notes

## When to use

Use this skill when the user asks to transcribe or summarise an audio note.

## Setup

Load the model once per session:

```python
from transformers import AutoModel
model = AutoModel.from_pretrained("acme-labs/voice-82m", trust_remote_code=True)
```

## Procedure

1. Ask for the audio file path.
2. Transcribe the file with the loaded model.
3. Summarise the transcript in three bullet points.

## Completion notes

Return the summary and offer the full transcript.
