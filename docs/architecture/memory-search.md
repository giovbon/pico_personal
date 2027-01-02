# Local memory search

In **Memórias**, choose **Nova memória**, enter a fact and select its classification. Choose **Enviar para revisão**, then **Confirmar memória**. Only confirmed, currently valid normal facts with agent access set to `allow` are searchable. The owner also needs `local_read` permission on each result. Sensitive facts are sealed and stay out of both indexes used for retrieval. Never enter credentials.

**Pesquisa** uses SQLite FTS5 by default. The optional model adds semantic matches for memories only. For example, with the Portuguese model below, a search for “carro” can find “Seguro do automóvel”. Indexing is asynchronous. Exact text works during indexing.

## Enable the Portuguese example

The server makes no network requests for search or model installation. To use an existing local binary, set `PICO_PERSONAL_EMBEDDING_MODEL` to its path or pass `--embedding-model` to `api serve`. For a reproducible example, download [Portuguese BPEmb](https://bpemb.h-its.org/pt/) separately. Review the upstream terms for your deployment. This example uses the 25,000-entry, 100-dimensional word2vec binary.

Run from the repository root with Go and Node.js 22 or later installed.

```sh
set -eu
dir="${XDG_DATA_HOME:-$HOME/.local/share}/pico-personal/models"
mkdir -p "$dir"
name=pt.wiki.bpe.vs25000.d100.w2v.bin
curl -fLsS "https://bpemb.h-its.org/pt/$name.tar.gz" -o "$dir/$name.tar.gz"
echo "a57d873c938651cd1e333bdd973c2d9a58c09b7c15f6b409797ac883ecb249f0  $dir/$name.tar.gz" | sha256sum -c -
tar -xOzf "$dir/$name.tar.gz" "data/pt/$name" > "$dir/$name"
export PICO_PERSONAL_EMBEDDING_MODEL="$dir/$name"
(cd web && npm install && npm run build)
go run ./cmd/pico-personal api serve
```

The variable applies to the current shell. Configure it in the service environment for subsequent launches. Restart after changing files. If a configured model fails validation, the server logs a warning and continues with lexical search. Back up the model separately if you need to reproduce results after recovery.

## How it works

- The immutable model reads little-endian binary word2vec data with UTF-8 tokens. Limits are one million entries, 4,096 dimensions and 512 MiB of vector payload. Budget extra memory for the vocabulary.
- The encoder lowercases Unicode words, skips frequent Portuguese function words and averages unit word vectors from the topic and content. It normalizes the result. For BPEmb it uses exact word-initial entries (▁ prefix) only. It does not run a full subword tokenizer. Unknown words, synonyms outside the vocabulary and context-dependent meanings can reduce recall.
- At startup, after normal confirmations and once per minute, a background worker looks for missing vectors in pages of 32. It rechecks content, classification, state and access at insertion. It skips records without known terms. There is no work in the PicoClaw hook.
- SQLite stores normalized little-endian FP32 vectors under the encoder revision and SHA-256 of the model file. A new model triggers a fresh index. Previous versions stay on disk but are excluded from the query.
- Memory search checks the same half-open validity interval in both retrieval paths. Prior versions remain available to historical storage queries. The web console uses the current time. A linear scan keeps the best cosine scores at or above 0.4. Reciprocal Rank Fusion combines these with FTS5 phrase matches using k = 60, up to three times the requested limit per list, capped at 100. Equal scores favor exact matches. The application checks the owner's read policy before returning any result.
- Console search stays local. The separate [memory context hook](memory-context.md) requires explicit configuration before it can add facts to model requests.

## FP16 comparison

With the example model loaded, run the following in another shell with the same model path.

```sh
PICO_BENCH_MODEL="$PICO_PERSONAL_EMBEDDING_MODEL" go test ./internal/embedding \
  -run Portuguese -bench Portuguese -benchmem -count=1 -v
```

The fixture pairs 16 short Portuguese queries with 16 synthetic personal notes. The benchmark scans all 16 notes for each of the 16 queries, using an FP32 query and float64 dot-product accumulation. Only stored vectors change precision. This isolates conversion and scoring costs, excluding SQLite, encoding, policy checks and FTS5.

| Measurement | FP32 | FP16 |
|---|---:|---:|
| Bytes per 100-dimensional vector | 400 | 200 |
| Expected top result meeting the 0.4 cutoff | 11/16 | 11/16 |
| Time per 16-query batch, Linux amd64, AMD EPYC 9V45 | 13.4 µs | 79.8 µs |

Both formats ranked the same note first in all 16 cases. The largest change in the top score was 0.0000451. Removing common Portuguese function words improved the result from 7 to 11 hits on this same fixture, so this is a development check with no independent quality estimate. FP32 remains the default. A larger held-out corpus and measurements on the target ARM64 device are needed before changing precision.
