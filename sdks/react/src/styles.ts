/**
 * Component styles. Everything is driven by CSS variables on `.ogauth-root`,
 * so an app can theme the components from its own stylesheet or through the
 * `appearance` prop (UI-2).
 */
export const css = `
.ogauth-root{--ogauth-color-primary:#1c1917;--ogauth-color-primary-text:#fff;--ogauth-color-text:#1c1917;--ogauth-color-muted:#6b645d;--ogauth-color-background:#fff;--ogauth-color-border:#dedad5;--ogauth-color-danger:#c2341b;--ogauth-color-success:#1c7c4a;--ogauth-radius:9px;--ogauth-font:system-ui,-apple-system,"Segoe UI",sans-serif;--ogauth-soft:color-mix(in oklab,var(--ogauth-color-text) 5%,var(--ogauth-color-background));--ogauth-ring:color-mix(in oklab,var(--ogauth-color-primary) 22%,transparent);--ogauth-shadow:0 1px 2px rgb(28 25 23/.06),0 1px 1px rgb(28 25 23/.04);font-family:var(--ogauth-font);color:var(--ogauth-color-text);line-height:1.5;box-sizing:border-box;-webkit-font-smoothing:antialiased}
.ogauth-dark{--ogauth-color-primary:#f5f3f0;--ogauth-color-primary-text:#1c1917;--ogauth-color-text:#f2efeb;--ogauth-color-muted:#aaa39b;--ogauth-color-background:#1d1b19;--ogauth-color-border:#3a3632;--ogauth-color-danger:#f2856e;--ogauth-color-success:#6fd19a;--ogauth-shadow:0 1px 2px rgb(0 0 0/.35);color-scheme:dark}
@media (prefers-color-scheme:dark){.ogauth-auto{--ogauth-color-primary:#f5f3f0;--ogauth-color-primary-text:#1c1917;--ogauth-color-text:#f2efeb;--ogauth-color-muted:#aaa39b;--ogauth-color-background:#1d1b19;--ogauth-color-border:#3a3632;--ogauth-color-danger:#f2856e;--ogauth-color-success:#6fd19a;--ogauth-shadow:0 1px 2px rgb(0 0 0/.35);color-scheme:dark}}
.ogauth-root *,.ogauth-root *::before,.ogauth-root *::after{box-sizing:inherit}
.ogauth-card{background:var(--ogauth-color-background);border:1px solid var(--ogauth-color-border);border-radius:calc(var(--ogauth-radius) + 6px);padding:32px 30px 30px;width:100%;max-width:400px;box-shadow:var(--ogauth-shadow),0 12px 32px -16px rgb(28 25 23/.14)}
.ogauth-title{font-size:20px;font-weight:600;letter-spacing:-.012em;line-height:1.25;margin:0 0 6px}
.ogauth-card>.ogauth-title:not(:has(+.ogauth-subtitle)){margin-bottom:22px}
.ogauth-subtitle{font-size:14px;color:var(--ogauth-color-muted);margin:0 0 22px}
.ogauth-form{display:flex;flex-direction:column;gap:16px}
.ogauth-field{display:flex;flex-direction:column;gap:6px;font-size:14px}
.ogauth-label{font-size:13px;font-weight:500}
.ogauth-input{font:inherit;font-size:14px;color:inherit;background:var(--ogauth-color-background);border:1px solid var(--ogauth-color-border);border-radius:var(--ogauth-radius);height:40px;padding:0 12px;width:100%;box-shadow:var(--ogauth-shadow);transition:border-color .15s,box-shadow .15s}
.ogauth-input::placeholder{color:var(--ogauth-color-muted);opacity:.7}
.ogauth-input:hover{border-color:color-mix(in oklab,var(--ogauth-color-border),var(--ogauth-color-text) 18%)}
.ogauth-input:focus-visible{outline:none;border-color:var(--ogauth-color-primary);box-shadow:0 0 0 3px var(--ogauth-ring)}
.ogauth-button:focus-visible,.ogauth-link:focus-visible,.ogauth-avatar:focus-visible,.ogauth-menu-item:focus-visible{outline:2px solid var(--ogauth-color-primary);outline-offset:2px}
.ogauth-input[aria-invalid="true"]{border-color:var(--ogauth-color-danger)}
.ogauth-input[aria-invalid="true"]:focus-visible{box-shadow:0 0 0 3px color-mix(in oklab,var(--ogauth-color-danger) 20%,transparent)}
.ogauth-hint{font-size:13px;color:var(--ogauth-color-muted)}
.ogauth-field-error{font-size:13px;color:var(--ogauth-color-danger)}
.ogauth-button{font:inherit;font-size:14px;font-weight:500;cursor:pointer;border-radius:var(--ogauth-radius);height:40px;padding:0 16px;display:inline-flex;align-items:center;justify-content:center;gap:8px;border:1px solid var(--ogauth-color-primary);background:var(--ogauth-color-primary);color:var(--ogauth-color-primary-text);width:100%;box-shadow:inset 0 1px 0 rgb(255 255 255/.12),var(--ogauth-shadow);transition:background-color .15s,border-color .15s,transform .1s}
.ogauth-button:hover:not(:disabled){background:color-mix(in oklab,var(--ogauth-color-primary),var(--ogauth-color-background) 12%)}
.ogauth-button:active:not(:disabled){transform:translateY(1px)}
.ogauth-button:disabled{opacity:.55;cursor:not-allowed}
.ogauth-button-secondary{background:var(--ogauth-color-background);color:var(--ogauth-color-text);border-color:var(--ogauth-color-border);box-shadow:var(--ogauth-shadow)}
.ogauth-button-secondary:hover:not(:disabled){background:var(--ogauth-soft)}
.ogauth-link{font:inherit;font-size:14px;font-weight:500;color:var(--ogauth-color-primary);background:none;border:0;padding:0;cursor:pointer;text-decoration:none;text-underline-offset:3px}
.ogauth-link:hover{text-decoration:underline}
.ogauth-link:disabled{opacity:.55;cursor:not-allowed}
.ogauth-alert{font-size:14px;border-radius:var(--ogauth-radius);padding:10px 12px;margin:0 0 16px;border:1px solid}
.ogauth-alert-error{color:var(--ogauth-color-danger);border-color:color-mix(in oklab,var(--ogauth-color-danger) 30%,transparent);background:color-mix(in oklab,var(--ogauth-color-danger) 7%,var(--ogauth-color-background))}
.ogauth-alert-success{color:var(--ogauth-color-success);border-color:color-mix(in oklab,var(--ogauth-color-success) 30%,transparent);background:color-mix(in oklab,var(--ogauth-color-success) 7%,var(--ogauth-color-background))}
.ogauth-divider{display:flex;align-items:center;gap:12px;font-size:12px;color:var(--ogauth-color-muted);margin:20px 0;text-transform:lowercase}
.ogauth-divider::before,.ogauth-divider::after{content:"";flex:1;height:1px;background:var(--ogauth-color-border)}
.ogauth-footer{font-size:14px;color:var(--ogauth-color-muted);margin:22px 0 0;display:flex;gap:6px 14px;flex-wrap:wrap;justify-content:center}
.ogauth-row{display:flex;justify-content:space-between;align-items:center;gap:8px}
.ogauth-stack{display:flex;flex-direction:column;gap:10px}
.ogauth-root [role="tablist"]{display:inline-flex;gap:2px;padding:3px;border-radius:calc(var(--ogauth-radius) + 1px);background:var(--ogauth-soft);border:1px solid var(--ogauth-color-border)}
.ogauth-root [role="tablist"] .ogauth-button{height:30px;padding:0 12px;font-size:13px;border-color:transparent;background:transparent;color:var(--ogauth-color-muted);box-shadow:none}
.ogauth-root [role="tablist"] .ogauth-button[aria-selected="true"]{background:var(--ogauth-color-background);color:var(--ogauth-color-text);box-shadow:var(--ogauth-shadow);border-color:var(--ogauth-color-border)}
.ogauth-userbutton{position:relative;display:inline-block}
.ogauth-avatar{width:36px;height:36px;border-radius:50%;border:1px solid var(--ogauth-color-border);background:var(--ogauth-color-primary);color:var(--ogauth-color-primary-text);font:inherit;font-weight:600;cursor:pointer;overflow:hidden;padding:0;display:grid;place-items:center;transition:box-shadow .15s}
.ogauth-avatar:hover{box-shadow:0 0 0 3px var(--ogauth-ring)}
.ogauth-avatar img{width:100%;height:100%;object-fit:cover}
@keyframes ogauth-pop{from{opacity:0;transform:translateY(-4px) scale(.98)}}
.ogauth-menu{position:absolute;right:0;top:calc(100% + 8px);min-width:232px;background:var(--ogauth-color-background);border:1px solid var(--ogauth-color-border);border-radius:calc(var(--ogauth-radius) + 2px);padding:6px;z-index:50;box-shadow:0 16px 40px -12px rgb(28 25 23/.28);animation:ogauth-pop .14s ease-out}
.ogauth-menu-header{padding:8px 10px 10px;font-size:13px;color:var(--ogauth-color-muted);border-bottom:1px solid var(--ogauth-color-border);margin-bottom:6px;overflow-wrap:anywhere}
.ogauth-menu-name{font-weight:600;font-size:14px;color:var(--ogauth-color-text)}
.ogauth-menu-item{display:block;width:100%;text-align:left;font:inherit;font-size:14px;color:inherit;background:none;border:0;border-radius:calc(var(--ogauth-radius) - 3px);padding:8px 10px;cursor:pointer}
.ogauth-menu-item:hover{background:var(--ogauth-soft)}
@media (prefers-reduced-motion:reduce){.ogauth-menu{animation:none}.ogauth-button,.ogauth-input{transition:none}}
`;

/** Theme overrides for the prebuilt components. */
export interface Appearance {
  variables?: {
    colorPrimary?: string;
    colorPrimaryText?: string;
    colorText?: string;
    colorMuted?: string;
    colorBackground?: string;
    colorBorder?: string;
    colorDanger?: string;
    colorSuccess?: string;
    borderRadius?: string;
    fontFamily?: string;
  };
  /**
   * The colour scheme: "light" (default), "dark", or "auto" to follow the
   * visitor's system setting. Variables you set still take precedence.
   */
  theme?: "light" | "dark" | "auto";
  /** Extra class name on the component's root element. */
  className?: string;
}

const variableNames: Record<keyof NonNullable<Appearance["variables"]>, string> = {
  colorPrimary: "--ogauth-color-primary",
  colorPrimaryText: "--ogauth-color-primary-text",
  colorText: "--ogauth-color-text",
  colorMuted: "--ogauth-color-muted",
  colorBackground: "--ogauth-color-background",
  colorBorder: "--ogauth-color-border",
  colorDanger: "--ogauth-color-danger",
  colorSuccess: "--ogauth-color-success",
  borderRadius: "--ogauth-radius",
  fontFamily: "--ogauth-font",
};

/** Props for a component root: class name plus CSS variables from `appearance`. */
export function rootProps(...appearances: (Appearance | undefined)[]): { className: string; style: Record<string, string> } {
  const style: Record<string, string> = {};
  const classes = ["ogauth-root"];
  // The innermost appearance with a theme decides it.
  let theme: Appearance["theme"];
  for (const a of appearances) {
    if (!a) continue;
    if (a.theme) theme = a.theme;
    if (a.className) classes.push(a.className);
    for (const [key, value] of Object.entries(a.variables ?? {})) {
      const name = variableNames[key as keyof typeof variableNames];
      if (name && value) style[name] = value;
    }
  }
  if (theme === "dark" || theme === "auto") classes.splice(1, 0, `ogauth-${theme}`);
  return { className: classes.join(" "), style };
}
