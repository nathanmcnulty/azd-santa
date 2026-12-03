# Santa backend cost and effort worksheet

Use this offline worksheet to compare the VM and Azure Container Apps (ACA)
against the same operating requirements. It records operator inputs and
qualification evidence. [Issue #46](https://github.com/nathanmcnulty/azd-santa/issues/46)
remains open for an equivalent backend comparison, including runtime,
persistence, recovery, failure and native-client evidence.

## Run the worksheet

From the repository root in PowerShell 7.6+, copy the synthetic example into
the ignored output directory and edit your copy.

```powershell
New-Item -ItemType Directory -Path ./out -Force | Out-Null
Copy-Item ./tools/sync_spike/backend-cost.example.json ./out/backend-cost.json
./tools/sync_spike/Compare-BackendCost.ps1 -Path ./out/backend-cost.json
```

1. Define one workload with client and backend versions, required functionality
   and authentication, device and traffic volumes, and event and rule sizes as
   relevant. Set one region, currency, billing period, availability window and
   duty scenario. Specify the durable state, log/event and backup retention,
   backup cadence, and recovery targets. Use another worksheet for another
   scenario. Include costs that continue during stopped hours.
2. Enter the monthly amounts in the shared currency. For each category, roll up
   all applicable meters for the application and its dependencies. In `basis`,
   list the meter rates, units, usage and arithmetic used for an estimate, or
   the statement period and included charges for an actual. Use `source` for
   the quote, meter, statement, or worksheet reference and `date` for its
   retrieval or observation date in YYYY-MM-DD format. Label each value
   `estimate`, `actual`, `historical`, or `synthetic` in `kind`. Use comparable
   billing terms and document any normalization. Leave unavailable items null
   or omit them. A literal zero needs the same provenance plus a reason in
   `basis`. Verify any applicable allowances and license terms before using them.
3. Record monthly operator hours with the same provenance fields. Include routine
   maintenance, patching and upgrades, device and certificate lifecycle,
   monitoring, backup and restore drills, and incident effort. Explain any
   amortization of one-time engineering effort or report it separately in the
   basis. Optionally add a local labor rate in the shared currency per hour.
4. Record dated evidence references and outstanding gaps in each backend's
   `evidence`. Use `qualified-equivalent` only when that backend has evidence
   for the full shared scenario. Use `provisional-non-equivalent` to track an
   engineering budget while qualification is open, including for ACA today.
   Use `incomparable` when the inputs describe different workloads, regions,
   duty cycles, or service or durability commitments.

| Category | Include where applicable |
| --- | --- |
| `compute` | Application, workers and dependency compute, request charges and other runtime meters |
| `persistentStorage` | Persistent disks and data services, transactions, retained state and registry storage |
| `networkIp` | Public or private IP charges |
| `networkEgress` | Outbound transfer |
| `networkOther` | Load balancing, DNS, certificates, private endpoints or other network charges |
| `backup` | Backup service, copies, retention and periodic recovery drill charges |
| `logs` | Ingestion, retention and queries |
| `licensing` | Required product, dependency or support licenses |

Assign each charge once. If a source bundles several charges in one category,
record that in the affected categories' basis.

Enter amounts as JSON numbers without a leading minus sign. Monthly charges
and the hourly rate support up to 14 integer digits. Monthly operator hours
support up to five. All inputs support up to four fractional places, counted
after expanding any scientific-notation exponent and including trailing
fractional zeros. Values outside these bounds are rejected. The bounds allow
the sum of eight cash categories and the labor product to be calculated exactly
with decimal arithmetic, including up to eight fractional places in labor
and combined totals.

## Read the report

The JSON report preserves the itemized inputs and lists missing cash categories.
A cash total requires an explicit amount for every category. Cash plus labor
also requires a supplied effort and hourly rate. When the optional rate is
absent, hours remain visible alongside any complete cash total. An incomparable
row has no cash or combined total. A complete provisional row is labeled
**provisional engineering budget only**.

`equivalentComparison` is true only when both backends are attested as
`qualified-equivalent` and both have complete cash totals. Optional labor
inputs have no effect on the flag. Review the cited evidence before comparing
the figures.
The worksheet validates the input and performs arithmetic. It does not verify
sources, qualify a backend, rank options or select a deployment.

The example uses invented amounts and leaves several fields open. The [Azure
spike meter snapshot](../tools/sync_spike/cost-assumptions.json) is dated
2026-10-19 and covers illustrative compute. The [VM lab cost notes](../experiments/vm/README.md#cost-and-stop-controls)
describe an earlier host illustration. Both are historical context for the
[community operating cost goals](community-and-workshop.md#rules-telemetry-and-total-operating-cost).
Use sources and observation dates appropriate to your own scenario.
