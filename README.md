# csvcheck

Audit CSV text for the shapes that become formula injection on spreadsheet
import: `=` formula cells, DDE/command strings, `+ - @` trigger cells,
pipe-led cells, unbalanced quoting, `HYPERLINK` lures, external workbook
references, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/csvcheck.js check <file>
node bin/csvcheck.js check <file> --json --fail-on-high
node bin/csvcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| C001 | high | cell starts with `=` |
| C002 | high | `DDE` or `cmd \|` execution string |
| C003 | high | cell starts with `+`, `-`, `@` |
| C004 | medium | cell starts with `\|` |
| C005 | medium | line has an odd (unbalanced) quote count |
| C006 | medium | `HYPERLINK(` lure |
| C007 | low | external `[book.xls]!A1` reference |
| C008 | low | file declares itself an example |

A `#` or `//` comment, or `csvcheck:ignore`, exempts line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/csvcheck.js check examples/sloppy.csv
score=83 high=1 medium=1 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (plain tables stay
silent, commented lines stay silent), multi-finding aggregation, scoring
and formatting.

## Limits

- Reads text with line-scoped regexes — no spreadsheet engine runs, no
  formula is evaluated, no link is fetched.
- Cannot know what an import filter, gateway, or hardened viewer already
  strips upstream.
- A clean report means no obvious injection shape, not "importing is safe".

## License

MIT
