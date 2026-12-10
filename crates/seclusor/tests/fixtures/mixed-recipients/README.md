# Mixed-recipients fixture

`mixed.age` is an ASCII-armored age file whose header holds one classic
(`X25519`) and one hybrid (`mlkem768x25519`) recipient stanza, with a valid
header MAC. `classic-identity.txt` and `hybrid-identity.txt` each decrypt it.
The keys are test-only.

age implementations refuse to encrypt to a mix of classic and hybrid
recipients. The file was written with age 0.13 by wrapping the classic
recipient so that it reports the post-quantum label.
