# What the Python server answered

This server was first written in Python, and the Go server was held to it: until the Python
source was removed, tests started both and compared what they said. These files are what the
Python server said in those tests, so that the Go server is still held to it.

| File | What was sent | Replayed by |
| --- | --- | --- |
| `http.json` | Requests in remote mode: methods, arguments, bodies, headers, tokens, paths | `internal/remote/recorded_test.go` |
| `stdio.json` | Whole sessions on stdio, well formed and not | `internal/mcpserver/recorded_test.go` |
| `refusals.json` | Settings that a server must not start with | `internal/cli/recorded_test.go` |
| `state.json` | A state file that the Python server left, as SQL | `internal/service/recorded_test.go` |
| `vectors.json` | What it computed (hashes, fingerprints, tokens, every rule for input and for text), and what it sent to and read from each ticketing system, Slack, an identity provider and the approval page | the `vectors_test.go` and adapter tests of each package |

The first four were made by running the server at `python-final` with what those tests sent
(`git show python-final:tests/test_go_remote.py` and the others beside it) and writing down
each answer, with what it logged. The clock stood at 1000 for `stdio.json` and at 1000000 for
`state.json`, and the tickets and scope file were the samples. The programs that wrote these
files were not kept. Those that wrote `vectors.json` are at that tag.

**They are not everything that could be sent.** These cases are left out, and have tests of
their own:

| Left out | Tested by |
| --- | --- |
| Tokens signed with another key, with the public key as a secret, or not at all | `TestABadTokenIsRefused` in `internal/remote` |
| Bodies that the Python server read and this one refuses: half a surrogate pair, 200 levels, thousands of digits | `TestABodyThatCannotBeReadWholeIsRefusedAndLogged` there |
| Bodies that are too long, and subscriptions | the other tests there |
| Settings of tenants and of push approvals | `internal/cli/tenants_test.go` and `push_test.go` |

The data is synthetic: the sample tickets, and credentials that are nobody's.

**Do not edit a recording to make a test pass.** The server that gave these answers is in the
repository's history, at the tag `python-final`. If the Go server is to answer otherwise from now on,
take the case out of the recording in the same change, and put a test that says the new answer
beside the code. `TestARecordingIsNotEdited` has a checksum of each file, to be changed with it.
The change log should say so too, for a client may rely on the old answer.

Long texts are shortened in the files. A list is the parts of one text, and `["a", 5000]` in it
is `a` 5000 times in a row. `{"same": 3}` is the fourth of the file's `shared` texts. Tokens are
made when the test runs, from what the file says is unusual about each.
