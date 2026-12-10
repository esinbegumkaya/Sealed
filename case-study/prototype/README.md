# Prototype (analysed in docs/CASE_STUDY.md)

The first prototype of this project: a TCP chat with UDP presence, a homemade key exchange and Fernet. It is kept unchanged as the subject of the case study. **Do not use it**: its key exchange can be broken in 23 tries and its messages can be forged.

`python -m sealed crack-prototype` demonstrates the attack.
