# Built-in components

These components work in every `.click` page, layout and component. They are HTML and CSS and load no JavaScript. Two options add a small script that Click writes itself: `persist` (625 B, 362 B gzipped) and `<ClickWasm>` (779 B, 500 B gzipped).

All text comes from attributes, so every label can be translated. Values are escaped. Controls are at least 44 px high (a tip's icon is smaller, its touch area is not), show keyboard focus, and support forced colors and reduced motion. A page gets only the CSS of the components it uses.

| Component | Attributes (default) |
| :--- | :--- |
| `<ClickTabs>` with `<ClickTab>` | `label`, `id`; tab: `label`, `open` |
| `<ClickAccordion>` with `<ClickItem>` | `exclusive`, `name`, `level` (heading level 2 to 6); item: `title`, `open` |
| `<ClickDisclosure>` | `label`, `open`, `dropdown` (the panel floats over the page) |
| `<ClickDialog>` | `id`, `title`, `trigger`, `close` (`Close`) |
| `<ClickMenu>` | `label`, `close` (`Close`), `id`, `fallback` (`details`, or `popover`) |
| `<ClickFilter>` | `legend`, `options`, `target`, `counts`, `id` |
| `<ClickTip>` | `label`, `icon` (`?`), `id` |
| `<ClickTheme>` | `label` (`Theme`), `system`, `light`, `dark` (labels), `default` (`system`), `persist`, `storage-key` (`click-theme`) |
| `<ClickCarousel>` | `label`, `previous`, `next` |
| `<ClickToc>` | `label`, `levels` (`2,3`), `id`, `sticky` |
| `<ClickField>` | `label`, `hint`, `error` |
| `<ClickScrollProgress>` | `scope` (`page` or `article`), `target` (`article`), `reduce-motion` (`hide` or `keep`) |
| `<ClickA11yDialog>` | `title`, `close`, `text`, `text-lg`, `contrast`, `motion`, `links`, `spacing`, `reset`, `statement-label`, `statement-href`, `persist`, `storage-key` (`click-a11y`) |
| `<ClickJsonLd>` | `data` |
| `<ClickWasm>` | `module`, `call`, `digits`, `label` |

Most also take `class`. Colors and corners follow `--click-bg`, `--click-fg`, `--click-border`, `--click-radius` and `--click-error`.

A component of your own in `src/components/` wins over a built-in one of the same name, except for `ClickScrollProgress`, `ClickA11yDialog` and `ClickJsonLd`.

## Examples

```html
<ClickTabs label="Plans">
  <ClickTab label="Monthly">...</ClickTab>
  <ClickTab label="Yearly" open>...</ClickTab>
</ClickTabs>

<ClickAccordion exclusive>
  {#each questions as q}<ClickItem title={q.title}>{q.answer}</ClickItem>{/each}
</ClickAccordion>

<ClickFilter legend="Show" options="all:All,web:Web,print:Print" target="work" counts />
<ul id="work"><li data-filter="web">...</li><li data-filter="web print">...</li></ul>

<ClickField label="Email" hint="We never share it." error="Enter an address such as a@b.test">
  <input type="email" name="email" required>
</ClickField>
```

`<ClickTab>` and `<ClickItem>` belong directly inside their parent. `{#each}`, `{#if}` and `<slot />` may stand between them. A misplaced tag, a missing label or a repeated id fails the build as `primitive-structure`.

## Behavior to know

- **Tabs** are radio buttons: arrow keys change the tab, and Tab moves into the panel. They print with all panels open. They do not use `role="tab"`, which promises keys that need a script.
- **Dialog** opens as a modal where the browser supports `command`, otherwise as a popover. Escape closes it and focus returns to the button. Do not put it inside a `<p>`.
- **Menu** is a drawer. Browsers without popovers get the same links in a `<details>` element. That copy is left out when the links contain ids or form fields, or with `fallback="popover"`; such browsers then show the links in the page. A link to a place on the same page does not close the drawer.
- **Filter** hides elements inside `target` whose `data-filter` lacks the chosen value; `all` shows everything. `counts` alone counts them at build time, and `counts="12,8,4"` sets the numbers. The filter stays hidden in browsers without `:has()`, which show all items.
- **Theme** sets `color-scheme`. Write your colors with `light-dark()` so they follow it.
- **Carousel** scrolls by touch, wheel and arrow keys. Browsers with `::scroll-button()` also show previous and next buttons.
- **Table of contents** lists the headings in `<main>` and gives an id to those without one. It is left out when there are no headings. `sticky` keeps it in view from 64rem up; use it only when the list has a column of its own, or it covers the text.
- **Accessibility options** open from any button with `popovertarget="click-a11y-dialog"`. The statement link follows `base_path` and `trailing_slash`.

## `persist`

Choices last for the current page unless `persist` is set. With it, Click writes `/_click/click-persist.<hash>.mjs`, adds `script-src 'self'` to the policy, and keeps the choices in the visitor's `localStorage` under `storage-key`. Reset removes them. If the browser blocks storage, choices last for the current page. Other scripts are still refused by the build.

## WebAssembly from Clack

```toml
[wasm]
text = "src/client/text.cl"
calc = { src = "src/client/calc.cl", mode = "numeric", alias = false }
```

```rust
#[no_mangle]
pub extern "C" fn area(width: f64, height: f64) -> f64 { width * height }
```

```html
<ClickWasm module="calc" call="area(width, height)" digits="2">
  <label>Width <input type="number" name="width" value="2" required></label>
  <label>Height <input type="number" name="height" value="3" required></label>
  <p>Area: <output name="result"></output></p>
</ClickWasm>
```

`click build` compiles each module with the `clack` on `PATH` and checks the call against it: the function, the number of values, and an input for each name. The result is written as text when the page loads and after every input. It is cleared when an input is invalid. `digits` formats the number for the page's language.

- `mode = "full"` (default) uses Clack's loader, with text, whole numbers up to 64 bits, range checks and panic messages (about 5 KB, 2 KB gzipped).
- `mode = "numeric"` uses a 183 B loader for functions that take and return only `f64`, `f32` or `i32`. It does not check ranges: a fraction passed to an `i32` is cut off. Other types fail the build.
- `alias = true` (default) also writes `/_click/<name>.mjs` for your own scripts: `import { load } from "/_click/calc.mjs"`. Those scripts still need a script setting in `[security]`.

Modules are cached in `.click-cache/wasm/` by compiler version, options, and every Clack file in the source's folder and below. In the project root only files next to it count. A file outside that folder that a module includes is not seen. Symbolic links to Clack files or folders there are refused.
