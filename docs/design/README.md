# Design documentation

How Chabi is built, from the whole system down to individual algorithms. These
documents describe **the code in this repository as it is today**. Planned work is in
the [roadmap](../roadmap.md), and is called planned wherever it is mentioned here.

| Document | Answers | Read it if you |
|---|---|---|
| [System design](system-design.md) | How does everything work together, end to end? What happens when something fails? How does it scale? | Are evaluating Chabi, or will run it |
| [C4 model](c4-model.md) | What are the parts, and how do they connect? | Want the picture first |
| [High-level design (HLD)](hld.md) | What is each part responsible for, and why was it designed this way? | Are reviewing the architecture |
| [Low-level design (LLD)](lld.md) | How exactly does each part work: algorithms, states, schema, concurrency? | Are changing the code |

**Reading order:** system design → C4 → HLD → LLD. Each one goes into more detail than
the last.

Related documents: [architecture](../architecture.md) (repository layout and Go
modules), [security model](../security.md) (threats, defences and trade-offs),
[deployment](../deployment.md) (running it) and [configuration](../configuration.md)
(every setting).

## Notation

Diagrams are [Mermaid](https://mermaid.js.org/) source inside the Markdown, so they are
reviewed and versioned with the code. GitHub draws them.

Structure diagrams follow the [C4 model](https://c4model.com/). Each box names its type
in square brackets, so colour is never the only way to tell them apart:

```mermaid
flowchart LR
    p["Person<br/>[Person]"]:::person
    s["Chabi<br/>[Software system]"]:::focus
    c["Part of Chabi<br/>[Container or component]"]:::part
    d[("Data<br/>[Data store]")]:::part
    e["Something else<br/>[External system]"]:::ext
    p -- "uses [protocol]" --> s
    s --> c --> d
    s -. "optional or occasional" .-> e

    classDef person fill:#14171C,stroke:#A3AAB8,color:#FFFFFF
    classDef focus fill:#14171C,stroke:#0A84FF,stroke-width:3px,color:#FFFFFF
    classDef part fill:#F6F4EF,stroke:#007AFF,stroke-width:2px,color:#14171C
    classDef ext fill:#5A6272,stroke:#A3AAB8,color:#FFFFFF
```

An arrow points from the side that starts the interaction to the side that answers.

In C4, a *container* is something that runs or stores data, such as a process or a
database. It does not mean a Docker container.

## Keeping these documents correct

Update them in the same pull request as the code:

| If you change | Update |
|---|---|
| A use case in `internal/service` | [LLD: core flows](lld.md#5-core-flows) |
| The schema or `store.Store` | [LLD: data design](lld.md#7-data-design) |
| Anything kept in memory | [LLD: state and concurrency](lld.md#9-state-and-concurrency) |
| A transport, module or package dependency | [C4 levels 2 and 3](c4-model.md) |
| How Chabi behaves when a dependency fails | [System design: failures](system-design.md#7-what-happens-when-something-fails) |
| A significant design decision | [HLD: decisions](hld.md#8-design-decisions) |
