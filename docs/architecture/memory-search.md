# Local memory search

In **Memórias**, choose **Nova memória**, enter a fact such as “Seguro do automóvel”, select normal classification, choose **Enviar para revisão**, then **Confirmar memória**. With Pititinga-1 installed, try “carro” in **Pesquisa** after indexing. Exact text search through SQLite FTS5 works during indexing.

Only confirmed, currently valid normal facts with agent access set to `allow` are searchable in the console. Each result requires owner `local_read` permission. Sensitive facts stay out of both search indexes. Never enter credentials.

## Install the local models

On Linux, run the installer once under the account that runs PicoPersonal. It uses curl, tar and GNU coreutils. It verifies SHA-256 digests before publishing either model. An existing verified installation can be reused. If verification fails, the script leaves the existing files untouched.

```sh
./scripts/install-embeddings.sh
(cd web && npm install && npm run build)
go run ./cmd/pico-personal api serve
```

Restart existing API and hook processes after installation. In **Sistema → Pesquisa no painel**, check for **altomar-br/pititinga-1 · 384 dimensões** and **BPEmb pt · 100 dimensões**. The console switch controls semantic retrieval in the panel. The [context hook](memory-context.md) remains opt-in. The API and hook never download models or send text to an embedding service.

By default both processes look under `$XDG_DATA_HOME/pico-personal/models` or `~/.local/share/pico-personal/models`. The installer places the following files there.

- [Pititinga-1](https://huggingface.co/altomar-br/pititinga-1/tree/3049cbc5b064851de495418a5769fa16136401cd) (Apache-2.0) uses `pititinga-1/model.safetensors` and `pititinga-1/tokenizer.json`. The Go encoder applies NFC, Sururu-32k byte-level BPE, mean pooling of raw FP32 token rows and L2 normalization. The standalone `./scripts/install-pititinga.sh` remains available.
- [Portuguese BPEmb](https://bpemb.h-its.org/pt/) uses `pt.wiki.bpe.vs25000.d100.w2v.bin`. Review upstream terms for your deployment. The legacy encoder lowercases words, skips common Portuguese function words and averages normalized vectors for exact word-initial entries. It skips unknown words and produces no vector if it recognizes none.

**Existing installations**. Unset previous model overrides for automatic discovery. Alternatively pass one path or a list using `PICO_PERSONAL_EMBEDDING_MODEL` or `--embedding-model`. The flag takes precedence. For example, on Linux use the following setting with your own absolute paths.

```sh
export PICO_PERSONAL_EMBEDDING_MODEL="/srv/models/pititinga-1:/srv/models/pt.wiki.bpe.vs25000.d100.w2v.bin"
```

An explicit empty setting disables embeddings. One explicit path selects one encoder. The loader accepts the first valid Pititinga export and the first valid word2vec file. Missing or invalid models are skipped. A legacy word2vec file can substitute for BPEmb. The API retains working encoders and always supports FTS5. For offline hosts, copy the verified files from a trusted installation. Backups exclude model files.

## Ranking

A query uses the following initial weights for the two semantic rankings. These are heuristics.

| Query | BPEmb | Pititinga-1 |
|---|---:|---:|
| One word, including trailing punctuation | 75% | 25% |
| Two words without a question cue | 50% | 50% |
| Three or more words, or a two-word question | 25% | 75% |

Two-word question cues include a question mark and common Portuguese interrogatives such as “onde” and “quando”. The console keeps cosine scores of at least 0.25 for Pititinga and 0.40 for word2vec. The hook requires 0.40 for each. Each model searches only vectors with matching ID, version, dimensions and format, with the same time and eligibility filters.

Each memory receives the sum of its weighted reciprocal positions across the semantic lists. A single available ranking stands on its own. Reciprocal Rank Fusion then combines this semantic list with FTS5 using k = 60, favoring literal matches in ties. Each memory appears at most once. The console considers up to three times the requested limit per source, capped at 100. Owner policy applies to each result.

## Storage and performance

The API worker walks eligible records by SQLite row ID at startup, after normal confirmations and once per minute. It computes missing embeddings outside the transaction, rechecks content and eligibility at insertion and commits up to 32 vectors at once. The hook only embeds queries. Existing vectors are reused when their encoder and version match. Old versions remain on disk until separately maintained.

Both processes load about 58 MiB of weights each, plus vocabulary, tokenizer and runtime overhead. The original text is stored once. Each eligible memory with both FP32 vectors uses 400 + 1,536 = 1,936 bytes of vector payload, plus SQLite pages, metadata and indexes. Documents, tasks and attachment metadata use lexical search only.

Search streams matching vectors from SQLite and retains the top candidates. Scans are linear in the eligible record count. The preferred encoder runs first. Both scans share one second in the console or 450 ms within the hook's 750 ms deadline. An incomplete scan is discarded. Completed rankings and FTS5 remain usable as long as the parent request is active. The budget covers vector retrieval, not total request latency.

| Eligible memories | Two FP32 vectors per memory, total payload | Mean dual search time |
|---:|---:|---:|
| 1,000 | 1.85 MiB | 4 ms |
| 10,000 | 18.46 MiB | 43 ms |
| 100,000 | 184.63 MiB | 446 ms |

These are single-client measurements over five iterations on Linux amd64 (AMD EPYC 9V45). A file-backed SQLite fixture repeats an unrelated vector to isolate scan cost. The numbers exclude initial indexing, network and HTTP authorization. A slower disk, concurrent requests or an ARM64 CPU can produce different timings. Recheck on the target machine before sizing a deployment.

## Reproducible checks

Run the following from the repository root after installation.

```sh
export PICO_PITITINGA_TEST_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/pico-personal/models/pititinga-1"
export PICO_BPEMB_TEST_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/pico-personal/models/pt.wiki.bpe.vs25000.d100.w2v.bin"
export PICO_BENCH_MODEL="$PICO_PITITINGA_TEST_DIR"
go test ./internal/embedding ./internal/storage -run 'Pititinga|Sururu|Portuguese|Dual' -count=1 -v
go test ./internal/embedding -run '^$' -bench Portuguese -benchmem -count=1
go test ./internal/storage -run '^$' -bench DualMemorySearch -benchtime=5x -benchmem
```

The reference tests check tokenizer IDs and normalized coordinates against Hugging Face tokenizers 0.22.2 and NumPy. The storage test checks reindexing, isolation from old vectors and the separate agent cutoff. The ordinary test suite works offline without the model.

Both synthetic retrieval tests rank 16 notes using vectors alone. The table counts queries whose intended note ranked first, before and after the console cutoff. The single-word fixture informed the provisional 0.25 cutoff. With the original 0.40 cutoff, no correct single-word result from Pititinga passed. The question fixture uses separate synthetic notes. A separate SQLite integration test runs both fixtures through the complete owner memory ranking path. With both encoders and FTS5 it placed the target first for 11/16 words and 14/16 questions. The weights were evaluated on these fixtures, so these figures do not predict performance on personal data.

| Encoder | Single words | Single words after cutoff | Questions | Questions after cutoff |
|---|---:|---:|---:|---:|
| Pititinga-1 FP32 | 9/16 | 4/16 | 14/16 | 14/16 |
| BPEmb pt 25k 100d | 12/16 | 11/16 | 10/16 | 10/16 |

For Pititinga, converting only stored vectors to FP16 preserved all 16 first-place rankings on the single-word fixture. The maximum top-score change was 0.0000213. On Linux amd64 (AMD EPYC 9V45), one batch of 16 queries against 16 notes took about 52 µs with FP32 and 304 µs with FP16 converted during scoring. These measurements exclude tokenization, SQLite, policy and FTS5. FP32 remains the storage format. A larger held-out corpus and measurements on the target ARM64 device are still needed.
