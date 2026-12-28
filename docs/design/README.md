# Design documentation

How Chabi is built, from the whole system down to individual algorithms. These
documents describe **the code in this repository as it is today**. Planned work is in
the [roadmap](../roadmap.md), and is called planned wherever it is mentioned here.

| Document | Answers | Read it if you |
|---|---|---|
| **[Chabi in pictures](visual-guide.md)** | What does Chabi do, and how does it work, in plain language? | **Are new to Chabi** |
| [Interactive diagrams](archify/README.md) | What are the main parts and flows, in five diagrams? | Like to zoom, search and follow connections |
| [System design](system-design.md) | How does everything work together, end to end? What happens when something fails? How does it scale? | Are evaluating Chabi, or will run it |
| [C4 model](c4-model.md) | What are the parts, and how do they connect? | Want the picture first |
| [High-level design (HLD)](hld.md) | What is each part responsible for, and why was it designed this way? | Are reviewing the architecture |
| [Low-level design (LLD)](lld.md) | How exactly does each part work: algorithms, states, schema, concurrency? | Are changing the code |
| [Single sign-on: threat model](sso-threat-model.md) (**not ready**) | What can go wrong with single sign-on, what stops it, and what is accepted? | Are reviewing single sign-on |
| [Single sign-on: review checklist](sso-review-checklist.md) (**not ready**) | Which rules are there, which test holds each one, and what was not tested? | Are reviewing single sign-on |

**Reading order:** Chabi in pictures → system design → C4 → HLD → LLD. Each one goes into
more detail than the last.

Related documents: [architecture](../architecture.md) (repository layout and Go
modules), [security model](../security.md) (threats, defences and trade-offs),
[deployment](../deployment.md) (running it) and [configuration](../configuration.md)
(every setting).

## Notation

Most diagrams are one of two kinds. The pictures are [draw.io](https://www.drawio.com/)
files. The more detailed diagrams are [Mermaid](https://mermaid.js.org/) source inside the
Markdown, and GitHub draws them. Both are reviewed and versioned with the code. The five
[interactive diagrams](archify/README.md) are made with Archify and have their own colours.

Structure diagrams follow the [C4 model](https://c4model.com/). Each box names its type
in square brackets, so colour is never the only way to tell them apart:

```mermaid
flowchart LR
    p["Person<br/>[Person]"]:::person
    s["Chabi<br/>[Software system]"]:::focus
    c["Part of Chabi<br/>[Container or component]"]:::part
    d[("Data<br/>[Data store]")]:::data
    e["Something else<br/>[External system]"]:::ext
    a["Your app or API<br/>[Software system]"]:::app
    k[("Secrets<br/>[Data store]")]:::secret
    p -- "uses [protocol]" --> a --> s
    s --> c --> d
    c --> k
    s -. "optional or occasional" .-> e

    classDef person fill:#EDE9FE,stroke:#7C3AED,stroke-width:2px,color:#14171C
    classDef app fill:#CCFBF1,stroke:#0F766E,stroke-width:2px,color:#14171C
    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

In flowcharts, light blue is a step, orange is a question, green is success, and rose is
an error or a security check. Mermaid sequence and database diagrams do not use these
colours for each kind of thing. In the package diagram, grey marks separate Go modules.

An arrow points from the side that starts the interaction to the side that answers.

In C4, a *container* is something that runs or stores data, such as a process or a
database. It does not mean a Docker container.

## Editing the diagrams

Use the [draw.io desktop app](https://github.com/jgraph/drawio-desktop/releases) or
[app.diagrams.net](https://app.diagrams.net/).

| File | What it is | Shown in the docs |
|---|---|---|
| [`diagrams/*.drawio.svg`](diagrams) | The 16 pictures. Each file is both the picture and the diagram you edit. `password-goal` shows something that is **not built yet** | Yes |
| [`diagrams/mermaid-diagrams.drawio`](diagrams/mermaid-diagrams.drawio) | An editable copy of all 41 Mermaid diagrams, one per page | **No.** The docs show the Mermaid source |

You cannot edit the interactive diagrams in draw.io. See
[how to change them](archify/README.md#changing-a-diagram).

**To change a picture:**

1. Open its `.drawio.svg` file in draw.io and edit it.
2. Save it with the same name, as an **editable SVG**. If you export it instead, choose
   SVG and include a copy of the diagram. **Without that copy, nobody can edit the file
   again.**
3. Look at it on a light and a dark background. Keep the white background and the
   colours above.
4. If the meaning changed, update the alt text and any Mermaid diagram of the same thing.

**To change a Mermaid diagram,** edit its source in the Markdown. Changing
`mermaid-diagrams.drawio` does not change the docs. It is a copy, and **nothing updates it
automatically**, so make the same change there or it will be out of date. If the two
differ, the Mermaid source is right.

Do not put real passwords, keys, addresses or customer names in a diagram. Anyone who can
read the file can read everything in it, including hidden layers and other pages.

## Keeping these documents correct

Update them in the same pull request as the code. **If a diagram shows what you changed,
update it, its draw.io copy and any interactive diagram of the same thing too:**

| If you change | Update |
|---|---|
| A use case in `internal/service` | [LLD: core flows](lld.md#5-core-flows) |
| The schema or `store.Store` | [LLD: data design](lld.md#7-data-design) |
| Anything kept in memory | [LLD: state and concurrency](lld.md#9-state-and-concurrency) |
| A transport, module or package dependency | [C4 levels 2 and 3](c4-model.md) |
| How Chabi behaves when a dependency fails | [System design: failures](system-design.md#7-what-happens-when-something-fails) |
| A significant design decision | [HLD: decisions](hld.md#8-design-decisions) |
