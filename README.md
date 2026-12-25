# Password Strength Analyzer

```
password-analyzer/
├── index.html
├── styles.css
├── app.js
├── analyzer.py
├── README.md
└── .github/workflows/pages.yml
```

## Run locally
`python -m http.server 8000`, then open http://localhost:8000 (opening the file directly will not work).

## Deploy to GitHub Pages
1. Create a new GitHub repository.
2. Put the *contents* of this folder at the repository root:
   `git init && git add . && git commit -m "Initial commit" && git branch -M main`
   `git remote add origin https://github.com/USER/REPO.git && git push -u origin main`
3. In the repository, open Settings → Pages → Source and choose **GitHub Actions**.
4. Open the Actions tab and run (or re-run) "Deploy to GitHub Pages".
5. Visit https://USER.github.io/REPO/

Without Actions: delete `.github`, then choose Source → Deploy from a branch → `main` / `(root)`.

## Privacy and limits
- No analytics, storage or logging. Pyodide is downloaded from jsDelivr; you are trusting that CDN's code.
- The optional breach check sends only a 5-character SHA-1 prefix.
- Scores and crack times are estimates. The built-in word list is small, so word-based passwords outside it can be overrated.
