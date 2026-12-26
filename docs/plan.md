# Plan

**Goal:** an alert in a prompt in which nobody can mistake the attacker's text for something else.

- [x] **1. Fence** (`fence.py`): random border, one line for one field, marks instead of spaces, visible hidden characters.
- [x] **2. Check without AI** (`signals.py`): values that look written for the reader, in three languages.
- [x] **3. Rule for code**: `allows` does not let a model close a suspicious alert.
- [x] **4. Command** (`cli.py`): show the fenced text, or check a file of alerts in a pipeline.
- [x] **5. Measurement** with logbait: with notes, without notes, and with attacks written against the fence.

## Decisions

- The notes stand after the border and not in the fields, so that they cannot be confused with the alert.
- The mark is `ˆ` (U+02C6). It is hardly ever used in logs, and a value that has it is still shown as one line.
- The check gives reasons and no score. A number would invite a threshold, and an attacker can stay below it.

## Later

- More models, and smaller ones.
- Words to the reader in more languages.
