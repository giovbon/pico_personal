# Local memory search

In **Memórias**, choose **Nova memória**, enter a fact such as “Seguro do automóvel”, select normal classification, choose **Enviar para revisão**, then **Confirmar memória**. With Pititinga-1 installed, try “carro” in **Pesquisa** after indexing. Exact text search through SQLite FTS5 works during indexing.

Only confirmed, currently valid normal facts with agent access set to `allow` are searchable in the console. Each result requires owner `local_read` permission. Sensitive facts stay out of both search indexes. Never enter credentials.

## Install Pititinga-1

The default local encoder is [altomar-br/pititinga-1](https://huggingface.co/altomar-br/pititinga-1/tree/3049cbc5b064851de495418a5769fa16136401cd), a Brazilian Portuguese static model published under Apache-2.0. PicoPersonal runs the reference FP32 export in Go on CPU. The weights occupy 48 MiB per process plus tokenizer and runtime overhead. The repository and binary omit model files.

On Linux, run the installer once as the account that runs the API. It uses curl and GNU coreutils, downloads only the pinned tokenizer and weights over HTTPS, verifies both SHA-256 digests and publishes them together. Existing installations are verified in place. A mismatch stops installation and leaves existing files intact.

```sh
./scripts/install-pititinga.sh
(cd web && npm install && npm run build)
go run ./cmd/pico-personal api serve
```

Restart existing processes after installation. In **Sistema → Pesquisa no painel**, check for **altomar-br/pititinga-1 · 384 dimensões** and enable semantic search. The API and the optional context hook never download files or call an embedding service. The hook remains disabled by default.

- With `PICO_PERSONAL_EMBEDDING_MODEL` unset, both processes discover `$XDG_DATA_HOME/pico-personal/models/pititinga-1` or `~/.local/share/pico-personal/models/pititinga-1`.
- For a different location, set the variable or `--embedding-model` to the directory containing `model.safetensors` and `tokenizer.json`. The CLI flag takes precedence.
- Replace any previous list of paths with the Pititinga-1 directory alone. An explicitly empty variable or flag disables embeddings.
- With no installation, search uses FTS5. A configured model that fails validation emits a warning and also falls back to FTS5. For offline hosts, copy both verified files from a trusted installation. Backups exclude model files.

## How it works

- The pinned Sururu-32k tokenizer preserves case and applies NFC normalization, the export's word and number splitting rules and byte-level BPE. The encoder pools raw token rows and normalizes the result to unit length. A zero vector falls back to lexical retrieval.
- At startup, after normal confirmations and once per minute, an API worker finds missing vectors in pages of 32. It rechecks content, classification, state and access before writing. The hook only encodes queries.
- SQLite identifies each vector by memory ID, model ID and version. The Pititinga version covers both files and the encoder revision. Existing embeddings remain on disk. The worker builds the new index automatically and queries use only matching vectors. Each 384-dimensional FP32 vector occupies 1,536 bytes before SQLite overhead.
- Both retrieval paths apply the same validity interval. Console search keeps cosine scores of at least 0.25. The optional [PicoClaw context hook](memory-context.md) retains a minimum of 0.40. Approval and disclosure rules still apply.
- Reciprocal Rank Fusion combines semantic hits with FTS5 phrase matches using k = 60, up to three times the requested limit per list, capped at 100. Equal scores favor exact matches. The owner policy filters each result before display.
- Vector retrieval has a one-second budget in the console and 450 ms in the hook. Incomplete scans fall back to FTS5.

## Reproducible checks

Run the following from the repository root after installation.

```sh
export PICO_PITITINGA_TEST_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pico-personal/models/pititinga-1"
export PICO_BENCH_MODEL="$PICO_PITITINGA_TEST_DIR"
go test ./internal/embedding ./internal/storage -run 'Pititinga|Sururu|Portuguese' -count=1 -v
go test ./internal/embedding -run '^$' -bench Portuguese -benchmem -count=1
```

The reference tests check tokenizer IDs and normalized coordinates against Hugging Face tokenizers 0.22.2 and NumPy. The storage test checks reindexing, isolation from old vectors and the separate agent cutoff. The ordinary test suite works offline without the model.

Both synthetic retrieval tests rank 16 notes using vectors alone. The table counts queries whose intended note ranked first, before and after the console cutoff. The single-word fixture informed the provisional 0.25 cutoff. With the original 0.40 cutoff, no correct single-word result from Pititinga passed. The question fixture uses separate synthetic notes. Neither fixture measures full hybrid search or performance on personal data.

| Encoder | Single words | Single words after cutoff | Questions | Questions after cutoff |
|---|---:|---:|---:|---:|
| Pititinga-1 FP32 | 9/16 | 4/16 | 14/16 | 14/16 |

With FTS5 and Pititinga-1 together, the SQLite integration test returned the intended note first for 4 of 16 isolated words and 14 of 16 questions on these fixtures.

For Pititinga, converting only stored vectors to FP16 preserved all 16 first-place rankings on the single-word fixture. The maximum top-score change was 0.0000213. On Linux amd64 (AMD EPYC 9V45), one batch of 16 queries against 16 notes took about 52 µs with FP32 and 304 µs with FP16 converted during scoring. These measurements exclude tokenization, SQLite, policy and FTS5. FP32 remains the storage format. A larger held-out corpus and measurements on the target ARM64 device are still needed.
