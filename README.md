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

## Vercel

Vercel runs the FastAPI application in `main.py`. Connect the Prisma Postgres resource to the Vercel project so `DATABASE_URL` is available to the production and preview environments. The local `chess_server.py` remains a separate SQLite-based server for development.
