# copy-polish: Rhythm, Markdown Hygiene & Turkish Synthetic Markers

> Companion catalog to [copywriting.md](./copywriting.md) and the `ui-refinery` core skill (`~/.gemini/config/skills/ui-refinery/SKILL.md`). Load on demand alongside [copywriting.md](./copywriting.md) when auditing prose rhythm, Markdown/punctuation hygiene, or Turkish copy (`TR-1`–`TR-7`). Core rules (`R-01`–`R-40`), Tone & Voice, Honesty & Evidence, Voice Calibration, Deterministic Scan CLI, and the Copywriting Skill Checklist live in [copywriting.md](./copywriting.md).

## Rhythm & Structure

### Rule of Three Overuse

- **The pattern:** every idea forced into a group of three to sound complete: "innovation, inspiration, and insights".
- **Why it reads as AI:** real lists have the number of items the content requires. A forced trio is a rhythm tell, and it appears across every section at once.
- **Before:**
  > Attendees can expect keynote sessions, panel discussions, and networking opportunities. They'll leave with innovation, inspiration, and industry insights.
- **After:**
  > The event includes talks, panels, and time for informal networking between sessions.
- **Rule:** R-05 (page structure), R-16 (natural prose rhythm), R-36.

### Negative Parallelism and Tailing Negations

- **The pattern:** "It's not just X, it's Y", "Not only X, but also Y", and clipped fragments tacked on as emphasis: "no guessing", "no wasted motion".
- **Why it reads as AI:** the construction is a formula the model reaches for to sound emphatic, whether or not the emphasis is earned.
- **Before:**
  > It's not just a dashboard, it's a command center. The options come from the selected item, no guessing.
- **After:**
  > The dashboard shows the data you select. The options come from the selected item without forcing you to guess.
- **Rule:** R-36.

### Aphorism Formulas

- **The pattern:** "X is the language of Y", "X is the currency of Z", "X is not a tool but a mirror", "Efficiency becomes a trap when".
- **Why it reads as AI:** a reusable formula that sounds profound without adding precision. It gestures at a point instead of stating it.
- **Before:**
  > Symmetry is the language of trust. Efficiency becomes a trap when teams forget the human layer.
- **After:**
  > Symmetric layouts feel more predictable to users. Teams can over-optimize workflows and miss how people actually work.
- **Rule:** R-36.

### Staccato Drama

- **The pattern:** a run of short declarative fragments to manufacture a punchline: "It had no preference. No prior. No nostalgia."
- **Why it reads as AI:** one short sentence for emphasis is fine; a run of them sounds engineered. The rhythm is even, the effect is theatrical.
- **Before:**
  > Then the old rules were gone. No templates. No defaults. No safety.
- **After:**
  > The old rules no longer applied, and every page had to be designed from scratch.
- **Rule:** R-36.

### Theatrical Takeaways

- **The pattern:** dramatic single-line stage directions and conclusion-labeling: "Read that again.", "Let that sink in.", "The message is clear:", "That distinction matters.", "The takeaway is simple:", "Here is the bottom line:".
- **Why it reads as AI:** it tells readers how to react to an ordinary statement instead of letting the evidence carry weight.
- **Before:**
  > Automated rollbacks cut customer downtime by 40%. Read that again. Let that sink in.
- **After:**
  > Automated rollbacks cut customer downtime by 40%.
- **Rule:** R-36.

### Synonym Cycling

- **The pattern:** swapping synonyms to avoid repeating a word: "the protagonist faces a challenge, the main character must adapt, the central figure persists".
- **Why it reads as AI:** models rewrite to dodge repetition penalties. Human writers repeat the clearest word when it is clearest.
- **Before:**
  > The checkout is fast. The process is quick. The flow is speedy.
- **After:**
  > The checkout is fast. Everything happens in three clicks.
- **Rule:** R-36.

### False Ranges

- **The pattern:** "from X to Y" where X and Y are not on a meaningful scale: "from onboarding to scale", "from first click to final invoice, and everything in between".
- **Why it reads as AI:** the range is an impressive-sounding frame that covers nothing specific.
- **Before:**
  > From first touch to final invoice, and everything in between.
- **After:**
  > Handles quotes, invoices, and payment reminders.
- **Rule:** R-36.

### Monotonous Sentence Cadence (`6.7` — Low Burstiness)

- **The pattern:** four or more consecutive mid-length sentences (`8–16` words each) in the same paragraph whose lengths stay within a one-word spread.
- **Why it reads as AI:** scrubbing banned words while keeping every sentence the exact same length produces a flat, metronomic drone. Human prose has *burstiness*: a short, direct statement followed by a longer clause that carries the mechanism or exception.
- **Before:**
  > The billing engine processes every invoice at midnight each day. The webhook worker retries failed deliveries three times per hour. The audit ledger records every state transition in real time. The dashboard displays active subscriptions for every regional account team.
- **After:**
  > Invoices clear at midnight. If a webhook fails, the worker retries three times over the next hour while the audit ledger records every state transition for regional account teams.
- **Rule:** R-36, R-37 (`6.7` in `check_synthetic_markers.py`).

### Deferred Subject

- **The pattern:** withholding the real subject behind an empty setup clause and a colon: "It's the silent killer of productivity: context switching.", "There's one thing every founder misses: distribution."
- **Why it reads as AI:** stages an ordinary noun as a theatrical reveal.
- **Before:**
  > There's one thing slowing your releases down: manual QA.
- **After:**
  > Manual QA slows your releases down.
- **Rule:** R-02.
- **Not a ban:** introducing a real multi-item list ("There are three plans: Starter, Team, and Enterprise").

### Self-Answered Questions

- **The pattern:** asking a rhetorical question only to answer it immediately: "So what does this mean for you? It means...", "Why does this matter? Because...", "How does it work? Simple."
- **Why it reads as AI:** self-interviewing filler that adds zero information.
- **Before:**
  > Why does this matter? Because every minute of downtime costs you customers.
- **After:**
  > Every minute of downtime costs you customers.
- **Rule:** R-02.
- **Not a ban:** an FAQ entry or a real question asked by a user.

### Participial Tack-Ons

- **The pattern:** a trailing `-ing` clause appending unchecked praise or importance: "..., highlighting its commitment to quality.", "..., ensuring peace of mind.", "..., making it ideal for teams of any size." (`check_synthetic_markers.py` `1.3`).
- **Why it reads as AI:** bolts Significance Inflation onto the end of an ordinary fact.
- **Before:**
  > The app encrypts files before upload, ensuring your data stays safe and giving you peace of mind.
- **After:**
  > The app encrypts files before upload.
- **Rule:** R-16, R-36, C-5.
- **Not a ban:** a participle carrying a concrete fact ("the job runs nightly, starting at 02:00 UTC").

### Anaphora Stacks

- **The pattern:** three or more consecutive sentences repeating the same opening frame: "It's faster. It's cheaper. It's simpler."
- **Why it reads as AI:** mechanical cadence that usually pairs with Rule of Three Overuse and Staccato Drama.
- **Before:**
  > It syncs in real time. It works offline. It never loses a draft.
- **After:**
  > It syncs in real time, works offline, and saves every draft.
- **Rule:** R-02.
- **Not a ban:** an intentional speech, slogan, or user-supplied voice sample.

### Escalation Tails

- **The pattern:** infomercial transitions announcing another feature instead of stating it: "But that's not all.", "And that's just the beginning.", "And it gets better."
- **Why it reads as AI:** oversells a plain next point.
- **Before:**
  > It imports your contacts in one click. But that's not all: it also removes duplicates.
- **After:**
  > It imports your contacts in one click and removes duplicates.
- **Rule:** R-02.

### Mic-Drop Closers

- **The pattern:** ending paragraphs on a short quotable aphorism restating the point: "Because in the end, simplicity wins.", "And that changes everything."
- **Why it reads as AI:** repeats the same theatrical beat at the end of every paragraph without adding a fact.
- **Before:**
  > The new editor saves every keystroke locally. Because when it comes to your work, nothing should ever be lost.
- **After:**
  > The new editor saves every keystroke locally, so a crash loses nothing.
- **Rule:** R-02.
- **Not a ban:** a single deliberate tagline supplied by the user.

### Summary Echo

- **The pattern:** closing short copy with a restatement opener: "In summary,", "In conclusion,", "Overall,", "All in all,", "At the end of the day," (`check_synthetic_markers.py` `5.2`).
- **Why it reads as AI:** recaps a few paragraphs the reader just finished in vaguer words.
- **Before:**
  > Dark mode is live, exports run twice as fast, and SSO is on for every plan. All in all, this update makes the app faster, safer, and easier to use.
- **After:**
  > Dark mode is live, exports run twice as fast, and SSO is on for every plan.
- **Rule:** R-02.
- **Not a ban:** a closing summary on a long report that adds a concrete decision, owner, or date.

### Reflexive Concession

- **The pattern:** an empty balance clause naming no real condition: "While X has its merits,", "Of course, every situation is different.", "That said, there's no one-size-fits-all answer."
- **Why it reads as AI:** gestures at balance without specifying when the claim fails.
- **Before:**
  > While every team is different, most will benefit from weekly releases.
- **After:**
  > [Name the concrete exception if sourced, or state the claim plainly: "Most teams benefit from weekly releases."]
- **Rule:** R-02.

## Hygiene & Markdown

### Em Dashes

- **The pattern:** the em dash character (`—`) used as an aside or connector: *"institutions — not the people — continue"*.
- **Why it reads as AI:** it is one of the most reliable AI tells, and the core bans it outright.
- **Rule:** R-02 forbids the em dash in any text. Replace each one, in rough order of preference: a period (start a new sentence), a comma (a tight aside), a colon (introduce an explanation), parentheses (a true aside), or restructure the sentence. Also catch spaced em dashes (` — `) and double hyphens (` -- `) used the same way.
- **Before:**
  > The policy — announced without warning — affects thousands of workers.
- **After:**
  > The policy, announced without warning, affects thousands of workers.
- **Before:**
  > You don't say "Netherlands, Europe" as an address — yet this mislabeling continues.
- **After:**
  > You don't say "Netherlands, Europe" as an address, yet this mislabeling continues.
- **False positive:** many editors and journalists use em dashes deliberately. On its own an em dash is not proof of AI. It counts when it sits in a cluster with other tells (R-02 still bans it in output, but do not rewrite the user's deliberate style without saying so).
- **Voice sample:** if the user provides a writing sample that uses em dashes, that sample is a direction rather than agent copy. Surface it the way R-37 says (name the character, name the rule, ask), then match the sample's frequency only if the owner keeps it. Never keep or cut them silently.

### Boldface Overuse

- **The pattern:** every key term bolded mechanically: **"OKRs**, **KPIs**, **BMC**".
- **Why it reads as AI:** emphasis everywhere is emphasis nowhere. The page shouts at the reader.
- **Before:**
  > It blends **OKRs**, **KPIs**, and **visual strategy tools** for planning.
- **After:**
  > It blends OKRs, KPIs, and visual strategy tools for planning.
- **Rule:** R-36.
- **Carve-out:** the structural labels inside the `ui-refinery` rules themselves (the `**FORBIDDEN**` / `**REQUIRED**` markers in the `ui-refinery` core skill) are documentation conventions, not the mechanical bold-every-key-term pattern above, and are exempt.

### Excessive Quotation Marks

- **The pattern:** long text studded with quotation marks: quoting words that do not need quoting, scare quotes around ordinary terms, and quotes used as a default for emphasis or hedging. The page reads quoted rather than written.
- **Why it reads as AI:** models reach for quotation marks as a default way to add distance, irony, or emphasis without writing it into the sentence. Dense quoting is a reliable machine tell in longer text.
- **Before:**
  > The "solution" "streamlines" your "workflow" so you can "focus" on "what matters."
- **After:**
  > The solution streamlines your workflow so you can focus on what matters.
- **Rule:** R-36.
- **Not a ban:** dialogue, short stories, quoted real sources, and titles of works keep their quotes. The tell is quotes doing the work the sentence should do. One scare quote used once for a real reason is fine; a cluster of them is not. Minimize, do not strip quotes that carry meaning.

### Inline-Header Lists

- **The pattern:** list items that start with a bolded header followed by a colon: "- **User Experience:** The UX has been improved".
- **Why it reads as AI:** the header restates what the item already says. It is a formatting habit, not a structure.
- **Before:**
  > - **User Experience:** The interface is easier to use.
  > - **Performance:** Load times are faster.
  > - **Security:** Data is encrypted.
- **After:**
  > The update improves the interface, speeds up load times, and encrypts data in transit.
- **Rule:** R-36.
- **Carve-out:** the `- **Tell:**` / `- **Why:**` / `- **Fix:**` headers that structure every `ui-refinery` module entry are a documentation convention, not the header-restates-the-item habit above, and are exempt.

### Title Case in List Elements

- **The pattern:** capitalizing every word inside regular bullet lists or feature items: `- Comprehensive Security Audits Across All Repositories`.
- **Why it reads as AI:** sentence case reads faster and avoids mechanical template formatting; proper nouns, acronyms, and genuine titles keep their capitalization.
- **Rule:** R-36.

### Emojis in Headings

- **The pattern:** decoration emojis leading headings or bullets: 🚀 Launch, 💡 Key insight, ✅ Next steps.
- **Why it reads as AI:** the emoji carries no information. It decorates instead of communicating.
- **Before:**
  > 🚀 **Launch Phase:** The product ships in Q3
  > 💡 **Key Insight:** Users prefer simple pricing
- **After:**
  > The product ships in Q3. User research showed a preference for simple pricing.
- **Rule:** R-36.

### Filler Phrases

- **The pattern:** "In order to" for "to", "Due to the fact that" for "because", "At this point in time" for "now", "It is important to note that" for nothing.
- **Why it reads as AI:** filler inflates the sentence without adding meaning. It is padding a model adds to sound formal.
- **Before:**
  > In order to achieve this goal, it is important to note that we need more data.
- **After:**
  > To reach this goal, we need more data.
- **Rule:** R-36.

### Excessive Hedging

- **The pattern:** multiple qualifiers stacked on one claim: "could potentially possibly", "may perhaps".
- **Why it reads as AI:** hedging everywhere makes the text sound evasive. One qualifier does the work.
- **Before:**
  > This could potentially possibly be the reason the feature went unused.
- **After:**
  > This may be why the feature went unused.
- **Rule:** R-36.

### Colon-Reveal Headings

- **The pattern:** metaphor + colon + real topic: "The Silent Killer: Why Your Builds Are Slow", "Beyond the Dashboard: Rethinking Analytics".
- **Why it reads as AI:** stages a theatrical first half before labelling the section.
- **Before:**
  > ## The Silent Killer: Why Your Builds Are Slow
- **After:**
  > ## Why your builds are slow
- **Rule:** R-02.
- **Not a ban:** a product/plan label colon ("Starter: up to 5 repos") or a direct benefit/question heading.

### Template Section Names

- **The pattern:** sections named after essay scaffolding instead of content: "Introduction", "Overview", "Key Takeaways", "Final Thoughts", "Conclusion", "Wrapping Up".
- **Why it reads as AI:** generic template headings whose body usually echoes earlier paragraphs.
- **Before:**
  > ## Key Takeaways
- **After:**
  > (Cut the heading/recap, or place one concrete summary line at the top.)
- **Rule:** R-05.
- **Not a ban:** formats with fixed conventions (academic papers, READMEs, API references).

### Bullets for an Argument

- **The pattern:** chopping a causal reasoning chain ("because"/"so") into disconnected bullets.
- **Why it reads as AI:** bullets erase logical links to look visually tidy.
- **Before:**
  > - Users drop off at signup
  > - The form has twelve fields
  > - Shorter forms convert better
- **After:**
  > Users drop off at signup because the form asks for twelve fields. Shorter forms convert better, so cut the fields we do not need.
- **Rule:** R-05.
- **Not a ban:** ordered steps, options, specs, and checklists belong in lists.

### Exclamation Stacking

- **The pattern:** exclamation marks on multiple neutral statements in one paragraph: "Setup takes two minutes! You'll love the new dashboard!"
- **Why it reads as AI:** manufactures excitement across every line instead of reserving emphasis.
- **Before:**
  > We've shipped dark mode! It's live for everyone today! Try it out!
- **After:**
  > Dark mode is live for everyone today.
- **Rule:** R-02.
- **Not a ban:** one exclamation in a genuinely excited voice or dialogue.

### Line-Per-Sentence Posts

- **The pattern:** social-post template with every sentence on its own line, a blank-line hook, "Here's what I learned:", a numbered list, an "Agree?" closer, and a wall of hashtags.
- **Why it reads as AI:** mechanical growth-poster frame reused regardless of content.
- **Before:**
  > We rewrote onboarding.
  >
  > It changed everything.
  >
  > Agree? #saas #growth
- **After:**
  > We rewrote onboarding and cut the signup form to three fields. Has anyone seen the opposite? #onboarding
- **Rule:** R-02, R-05.
- **Not a ban:** a single isolated line for emphasis or a user-supplied posting style sample.

## Turkish Synthetic Markers (`TR-1` to `TR-7`)

When authoring or reviewing Turkish copy, product UI strings, or technical documentation (`--lang tr` or `--lang auto`), apply the same de-AI prose discipline to machine-translated calques and Turkish brochure tropes:

### `TR-1`: Turkish Negative Parallelism (`Sadece X değil, aynı zamanda Y`)

- **The pattern:** `sadece/yalnızca X değil, aynı zamanda Y`, `bir X olmaktan öte`, or `X değil, bir Y'dir` used to manufacture depth.
- **Why it reads as AI:** direct calque of English `It's not just X, it's Y`. Natural Turkish states what the thing is without staging a contrast nobody asked for.
- **Before:**
  > Bu uygulama sadece bir görev yöneticisi değil, aynı zamanda ekip kültürünüzün yeni yaşam tarzıdır.
- **After:**
  > Bu uygulama ekibinizin günlük görevlerini ve teslim tarihlerini tek ekranda toplar.
- **Rule:** R-36.

### `TR-2`: Turkish Inflated Significance (`Kritik bir rol oynamaktadır`)

- **The pattern:** `kritik/hayati/kilit bir rol oynamaktadır`, `adeta bir ... niteliğindedir`, `devrim niteliğinde`, `dönüm noktası niteliğindedir`, `yeni bir çağ başlatmaktadır`, `mihenk taşı`, `ev sahipliği yapmaktadır`.
- **Why it reads as AI:** ceremonious significance claims and formal `-mektedir/-maktadır` padding where a direct verb (`vardır`, `içerir`, `azaltır`) belongs.
- **Before:**
  > Önbellek katmanımız sistem performansında kritik bir rol oynamaktadır ve devrim niteliğinde bir hız sunar.
- **After:**
  > Önbellek katmanı veritabanı sorgu süresini 120 milisaniyeden 15 milisaniyeye düşürür.
- **Rule:** R-16, R-36.

### `TR-3`: Turkish Brochure Vocabulary & English Calques (`Bir üst seviyeye taşıyın`)

- **The pattern:** `bir üst seviyeye taşıyın`, `potansiyelinizi ortaya çıkarın`, `kusursuz bir deneyim`, `kusursuz bir şekilde`, `dinamik dünyasında`, `geniş bir yelpazede`, `bütüncül bir yaklaşım`, `uçtan uca çözüm`, `kalbinde yer alan`, `kapılarını aralamaktadır`, `harmoni`, `serüven`.
- **Why it reads as AI:** literal translations of English software buzzwords (`take to the next level`, `unlock your potential`, `seamlessly`, `in the dynamic world of`).
- **Before:**
  > İş akışınızı bir üst seviyeye taşıyın ve ekibinizin potansiyelini kusursuz bir şekilde ortaya çıkarın.
- **After:**
  > Tekrarlayan onay adımlarını otomatikleştirerek haftalık rapor süresini kısaltın.
- **Rule:** R-16, R-36.

### `TR-4`: Trailing Converb Commentary (`..., önemini vurgulayarak`)

- **The pattern:** tacking a trailing `-erek/-arak` clause onto the end of a sentence (`..., önemini vurgulayarak`, `..., deneyim sunarak`, `..., katkı sağlayarak`, `..., gözler önüne sererek`).
- **Why it reads as AI:** mirrors the English trailing `-ing` participle clause (`..., highlighting its importance`). Turkish syntax places adverbial `-erek/-arak` clauses before the main verb, never as a tacked-on summary at the end.
- **Before:**
  > Sistem her gün binlerce işlemi doğruluyor, güvenliğin önemini vurgulayarak.
- **After:**
  > Sistem her gün binlerce işlemi doğruluyor.
- **Rule:** R-16, R-36.

### `TR-5`: Didactic Filler & Summary Openers (`Unutmamak gerekir ki`, `Sonuç olarak`)

- **The pattern:** `Unutmamak/Belirtmek/Vurgulamak gerekir ki`, `İlk olarak belirtmek gerekir ki`, `Şunu da unutmamak gerekir ki`, `Günün sonunda`, and paragraph openers like `Sonuç olarak,`, `Özetle,`, `Genel olarak değerlendirildiğinde,`.
- **Why it reads as AI:** throat-clearing before an ordinary statement or a formulaic essay conclusion.
- **Before:**
  > Unutmamak gerekir ki yedekleme işlemi zaman alır. Sonuç olarak, planlama şarttır.
- **After:**
  > Yedekleme işlemi veri boyutuna göre 10 ila 30 dakika sürer; bakım penceresini buna göre seçin.
- **Rule:** R-36.

### `TR-6`: Turkish Chatbot Leftovers (`Umarım bu yardımcı olur`)

- **The pattern:** `Umarım bu yardımcı olur`, `Başka bir sorunuz olursa`, `Harika bir soru`, `İşte ... hakkında bilmeniz gerekenler`.
- **Why it reads as AI:** conversational assistant wrappers left inside deliverables or documentation.
- **Before:**
  > İşte kurulum adımları hakkında bilmeniz gerekenler. Umarım bu yardımcı olur!
- **After:**
  > Kurulum için aşağıdaki üç komutu sırayla çalıştırın.
- **Rule:** R-36.

### `TR-7`: Turkish Bureaucratic Passive & Rhetorical Bridges (`olanak tanımaktadır`, `İşte tam bu noktada`)

- **The pattern:** bureaucratic `-mektedir/-maktadır` verb padding (`olanak tanımaktadır`, `imkân sağlamaktadır`, `gerçekleştirilmektedir`) and synthetic rhetorical bridges (`Peki, bu neden önemli?`, `Peki bu ne anlama geliyor?`, `İşte tam da bu noktada`).
- **Why it reads as AI:** models default to stiff institutional passives (`olanak tanımaktadır` instead of `sağlar` or direct active verbs) and translate English blog signposting (`So why does this matter?`, `That's where X comes in`) word for word.
- **Before:**
  > Peki, bu neden önemli? İşte tam da bu noktada yeni doğrulama motorumuz devreye girerek hataları önlemeye olanak tanımaktadır.
- **After:**
  > Yeni doğrulama motoru şema hatalarını derleme aşamasında yakalar.
- **Rule:** R-02, R-16, R-36.
