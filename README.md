# FendKey, the tool for your computer

It moves the API keys written in your projects to your [FendKey](https://fendkey.com) vault, and writes FendKey keys in their place. You can then freeze a key from your phone.

Published by MonTatoueur SAS, France. This repository exists so that you, or your AI, can read the code before running it.

## What it does with your keys

- `scan` looks for keys and shows their names. It changes nothing and sends nothing.
- `protect` shows a code. Nothing else leaves your computer until you type that code in FendKey. Then your real keys go to your vault, on our servers, where they are encrypted.
- Your projects then send their requests through `proxy.fendkey.com`, which adds the real key. So we see your keys in passing.
- A site already online keeps its real keys and keeps working: nothing changes there until you decide to move it.
- A copy of your files as they were, real keys included, stays in `~/.fendkey` until you run `clean`. `undo` puts everything back.

All that it reads, sends and changes: https://fendkey.com/tool/ (in French: https://fendkey.com/fr/outil/)

FendKey is new, and no outside firm has audited it yet.

## What is here

| File | What it holds |
| --- | --- |
| `fendkey.mjs` | All of our code, put together in one file, not minified |
| `libraries.mjs` | Two public libraries: [zod](https://github.com/colinhacks/zod) and [aws4fetch](https://github.com/mhart/aws4fetch), both under the MIT license |
| `package.json` | The package. It has no install script and nothing to download besides itself |
| `LICENSES.txt` | The licenses of these two libraries |

These are the files that `npx` runs. To check it:

```sh
curl -s https://fendkey.com/cli-1.4.0.tgz | tar -xzO package/fendkey.mjs | diff - fendkey.mjs && echo same
```

The servers and the apps of FendKey are not in this repository.

## Run it

In the folder of a project, with Node.js 20 or later:

```sh
npx -y https://fendkey.com/cli-1.4.0.tgz scan .
```

## A security problem

Please do not write about it in public first. Email contact@montatoueur.fr: see https://fendkey.com/.well-known/security.txt

## Rights

You may read this code, check it and run it to use FendKey. All other rights are reserved. The libraries keep their own licenses.
