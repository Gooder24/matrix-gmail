# matrix-gmail

Gmail for [Weft](https://github.com/Gooder24/weft): one binary that signs Gmail accounts in, sends mail from them,
shows one-time codes the moment they arrive, imports All Mail into Weft's archive and moves Promotions and Social to
Trash. It replaces Weft's Python Gmail bridge (`server/gmail/`) and keeps everything that bridge had: the same HTTP
API, port, state files and archive rows, so Weft and the stored logins do not notice the swap.

It is not a mautrix bridge: mail has no rooms. Its provisioning API is the subset of mautrix bridgev2's that Weft's
Accounts page uses, so Gmail looks like any other network there.

## Commands

    matrix-gmail [serve]            the bridge: logins, sending, one-time codes (127.0.0.1:$PORT, 29323)
    matrix-gmail import             All Mail of every login into ~/matrix-spike/archive/archive.db, read-only
    matrix-gmail cleanup [--apply]  Promotions and Social of the accounts cleanup-policy.json enables to Trash

The environment is the Python bridge's: `ADMIN_MXID`, `HOMESERVER`, `STATE_DIR`, `PORT`, `IMAP_HOST`, `IMAP_PORT`,
`SMTP_HOST`, `SMTP_PORT`, `GOOGLE_AUTH_URL`, `GOOGLE_TOKEN_URL`, `CHECK_SECONDS`, `RETRY_SECONDS`; `IMAP_CAFILE`,
`PUSH_CAFILE` and `PUSH_HOSTS` are for tests.

## What it does

* **Sign-in:** through Google (OAuth for a Desktop client of your own, `STATE_DIR/google-client.json`; the browser
  goes back to a loopback address nothing listens on, and you paste that address) or with a Google app password,
  never the account's real password. Logins live in `STATE_DIR/accounts.json`, mode 600.
* **Sending:** `POST /_matrix/provision/v3/send/<login>` over Gmail's SMTP with the same login, files from the
  homeserver (18 MB of files, which base64 makes the 25 MB Gmail takes), an answer in a thread with its `In-Reply-To` and `References`.
* **One-time codes:** an IMAP IDLE connection on each account's INBOX, read-only and with `BODY.PEEK`, so nothing is
  marked read. Codes stay in memory for ten minutes and reach Weft through a long poll; an account set to notify
  also sends an empty Web Push signed with the bridge's own VAPID key. A mail that signs in by a link instead
  („Your secure link to Claude is here“, „Log in to Wolt“) comes the same way with its `link` and no `code`. Outlook's
  mail, which github.com/Gooder24/matrix-microsoft writes into the archive, is read from there (read-only, every
  3 s) and shown the same way under the login `outlook:<address>`.
* **Trash on request:** `POST /_matrix/provision/v3/trash` `{"ids": [archive ids]}` moves those mails from All Mail to
  Trash (`UID SEARCH X-GM-MSGID`, `UID MOVE`, never expunged, audited like the cleanup); Weft's connectors ask for it
  once a mail is in one of their chats.
* **Forwarding on request:** `POST /_matrix/provision/v3/forward` `{"id": archive id, "to": addresses}` sends one mail on
  from the account it came to: a short note who wrote it and when, then the mail's own content as it came (HTML,
  pictures, files), marked `Auto-Submitted`. Weft's automatic forwarding asks for it.
* **Import:** All Mail newest first, in resumable batches per account (`UIDVALIDITY` and UID), drafts left out,
  attachments content-addressed under `archive/media/gmail/`. It only reads: `EXAMINE`, `UID SEARCH`, `UID FETCH`
  with `BODY.PEEK[]`. Each pass writes the archived mail no UID of All Mail is any more (deleted in Gmail: Trash, Spam)
  into the archive's `mail_gone`, which Weft's lists leave out, and takes back what is there again (`gmail_uid` maps
  UIDs to mail, asked once per UID with `X-GM-MSGID`).
* **Cleanup:** Gmail's own `category:promotions` and `category:social` search moved to the special-use Trash with
  `UID MOVE`, never expunged, only for accounts a policy file names, every move written to an audit log first.

## Reading mail the way Python did

The archive keeps what the Python import wrote, so the Go import has to write the same rows for the same bytes.
`internal/mail` is a port of the parts of Python 3.13's `email` package the import used: the feed parser that cuts a
mail into parts, header parsing for addresses and unstructured text with RFC 2047 words, `get_body` and
`iter_attachments`, base64, quoted-printable and uuencode as `binascii` decodes them, and every charset Python's
codecs know (the single-byte ones and the two-byte Chinese and Korean ones from tables dumped out of Python, the rest
through `golang.org/x/text`). Where Python 3.13 raised an exception on a mail (an address group followed by more
addresses), this one reads the mail.

## Checks

    export GOFLAGS=-tags=sqlite_fts5   # archive.db's full-text index; internal/archive/fts5.go refuses a build without it
    go vet -composites=false ./... && staticcheck ./... && go test ./...

The tests carry Python's own answers as data: addresses, base64 and two-byte charsets decoded by Python, the code
detector's corpus, and the cleanup and draft checks of the Python bridge. Weft's verification compares this binary
with the Python bridge on generated mail and against fake Gmail, homeserver and Google servers.

## License

AGPL-3.0, like Weft.
