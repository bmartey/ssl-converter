# Contributing

Bug reports, ideas and small fixes are welcome.

## Before you share anything

Never put real certificates, keys or domain names in an issue, a pull request or a test. Use made-up names such as `example.com` and test addresses such as `10.0.0.5`.

## Suggest a change

1. For anything larger than a small fix, open an issue first so we can agree on it.
2. Fork the repository and make the change in a new branch.
3. Run the tests (needs Docker):

   ```
   docker build -t ssl-converter:test .
   docker run --rm --network none --read-only -v "$PWD/tests:/t:ro" --entrypoint python ssl-converter:test -u /t/test_convert.py
   ```

4. Open a pull request that says what changed and why.

## Keep it safe

- The app listens on `127.0.0.1` only. Keep it that way.
- Uploaded files and keys must never be written to disk or logged.
