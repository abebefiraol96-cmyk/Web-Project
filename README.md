# DocVerify

Checks an uploaded document against the issuing organization's signed record.

## The project in six folders
| Folder | What it does |
|---|---|
| `public/` | The web pages users see |
| `app/` | The logic: login, checking, reports |
| `issuer/` | The small API on each of the four issuer servers |
| `database/` | Tables for the verifier and the issuers |
| `storage/` | Uploads, logs, certificates and trusted keys |
| `tests/` | Automated tests |

`bin/` holds two optional command-line tools. The other root files configure Docker, Git and testing.

## How a check works
1. The user uploads a file and types its reference and details.
2. The verifier asks the matching issuer server for the record.
3. It compares the details, the issuer's signature and the file's hash.
4. The result is VERIFIED, PENDING (an officer reviews a photo) or INVALID.

Setup steps are in `SETUP.md`.
