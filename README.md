# The Quiet Square

A browser-based chess site with local and computer play, clocks, accounts, saved match history, and Wi-Fi rooms.

## Run locally

Run the server with Python 3:

```powershell
python chess_server.py
```

Then open [http://127.0.0.1:8766/chess.html](http://127.0.0.1:8766/chess.html).

## Tests

```powershell
python -m unittest -v test_chess_server.py
```

## Hosting note

The current backend uses Python's built-in HTTP server, a local SQLite database, and in-memory Wi-Fi rooms. It needs a Vercel-compatible API and shared persistent storage before the account, history, and online-room features can run reliably on Vercel.
