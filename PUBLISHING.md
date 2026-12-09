# Publishing bugbrief to GitHub

These steps are for you to run. Nothing here has been done for you, and no commit has been made, so the author name on the first commit will be yours.

## 1. Move the project out of AgentDock

`bugbrief/` currently sits inside the AgentDock folder, which is a different Git project. Copy it somewhere on its own so the two do not get mixed up:

```sh
cp -R "<path to AgentDock>/bugbrief" ~/bugbrief
cd ~/bugbrief
rm -rf .git bugbrief/__pycache__ tests/__pycache__
```

## 2. Test it on a real failure first

```sh
python3 -m unittest discover -s tests
cd <any project of yours that has a failing command>
python3 ~/bugbrief/bugbrief/__main__.py --version   # or: pip install ~/bugbrief
bugbrief -t "test run" -- <a command that fails>
```

Open `bugbrief-report.md` and read all of it. Look for your name, company, internal hostnames, customer names and anything that looks like a key. If something private is still there, do not publish yet. Tell me what slipped through and I will add a rule for it.

## 3. Create the repository

```sh
git init -b main
git add .
git status          # check that no report file or cache folder is listed
git commit -m "Initial commit"
```

If Git says it does not know who you are, run `git config --global user.name "Your Name"` and `git config --global user.email "you@example.com"`. The email you use appears in the public history.

On github.com choose New repository, enter `bugbrief`, and leave "Add a README" and "Add a license" unchecked because the project already has both. Then:

```sh
git remote add origin https://github.com/YOUR-USERNAME/bugbrief.git
git push -u origin main
```

## 4. Before you announce it

- Check `https://pypi.org/project/bugbrief/` and `https://www.npmjs.com/package/bugbrief` again. Both returned "not found" on 2026-12-09.
- Add a short screen recording or screenshot of a report to the top of the README. It is the one thing the project is missing.
- Search a trademark database for your country.
- Optional: publish to PyPI with `python3 -m pip install build twine`, `python3 -m build`, then `python3 -m twine upload dist/*`. Do this only after you are happy with the reports, because a published version cannot be replaced, only superseded.
