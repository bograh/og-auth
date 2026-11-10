/**
 * Component styles. Everything is driven by CSS variables on `.ogauth-root`,
 * so an app can theme the components from its own stylesheet or through the
 * `appearance` prop (UI-2).
 */
export const css = `
.ogauth-root{--ogauth-color-primary:#0f172a;--ogauth-color-primary-text:#fff;--ogauth-color-text:#0f172a;--ogauth-color-muted:#64748b;--ogauth-color-background:#fff;--ogauth-color-border:#cbd5e1;--ogauth-color-danger:#b91c1c;--ogauth-color-success:#15803d;--ogauth-radius:8px;--ogauth-font:system-ui,-apple-system,"Segoe UI",sans-serif;font-family:var(--ogauth-font);color:var(--ogauth-color-text);line-height:1.5;box-sizing:border-box}
.ogauth-root *,.ogauth-root *::before,.ogauth-root *::after{box-sizing:inherit}
.ogauth-card{background:var(--ogauth-color-background);border:1px solid var(--ogauth-color-border);border-radius:calc(var(--ogauth-radius) + 4px);padding:28px;width:100%;max-width:380px}
.ogauth-title{font-size:20px;font-weight:600;margin:0 0 4px}
.ogauth-subtitle{font-size:14px;color:var(--ogauth-color-muted);margin:0 0 20px}
.ogauth-form{display:flex;flex-direction:column;gap:14px}
.ogauth-field{display:flex;flex-direction:column;gap:4px;font-size:14px}
.ogauth-label{font-weight:500}
.ogauth-input{font:inherit;color:inherit;background:var(--ogauth-color-background);border:1px solid var(--ogauth-color-border);border-radius:var(--ogauth-radius);padding:9px 11px;width:100%}
.ogauth-input:focus-visible,.ogauth-button:focus-visible,.ogauth-link:focus-visible,.ogauth-avatar:focus-visible,.ogauth-menu-item:focus-visible{outline:2px solid var(--ogauth-color-primary);outline-offset:2px}
.ogauth-input[aria-invalid="true"]{border-color:var(--ogauth-color-danger)}
.ogauth-hint{font-size:13px;color:var(--ogauth-color-muted)}
.ogauth-field-error{font-size:13px;color:var(--ogauth-color-danger)}
.ogauth-button{font:inherit;font-weight:500;cursor:pointer;border-radius:var(--ogauth-radius);padding:10px 14px;border:1px solid var(--ogauth-color-primary);background:var(--ogauth-color-primary);color:var(--ogauth-color-primary-text);width:100%}
.ogauth-button:disabled{opacity:.6;cursor:not-allowed}
.ogauth-button-secondary{background:var(--ogauth-color-background);color:var(--ogauth-color-text);border-color:var(--ogauth-color-border)}
.ogauth-link{font:inherit;font-size:14px;color:var(--ogauth-color-primary);background:none;border:0;padding:0;cursor:pointer;text-decoration:underline}
.ogauth-alert{font-size:14px;border-radius:var(--ogauth-radius);padding:10px 12px;margin:0 0 14px;border:1px solid}
.ogauth-alert-error{color:var(--ogauth-color-danger);border-color:var(--ogauth-color-danger)}
.ogauth-alert-success{color:var(--ogauth-color-success);border-color:var(--ogauth-color-success)}
.ogauth-divider{display:flex;align-items:center;gap:10px;font-size:13px;color:var(--ogauth-color-muted);margin:16px 0}
.ogauth-divider::before,.ogauth-divider::after{content:"";flex:1;height:1px;background:var(--ogauth-color-border)}
.ogauth-footer{font-size:14px;color:var(--ogauth-color-muted);margin:18px 0 0;display:flex;gap:6px;flex-wrap:wrap}
.ogauth-row{display:flex;justify-content:space-between;align-items:center;gap:8px}
.ogauth-stack{display:flex;flex-direction:column;gap:8px}
.ogauth-userbutton{position:relative;display:inline-block}
.ogauth-avatar{width:36px;height:36px;border-radius:50%;border:1px solid var(--ogauth-color-border);background:var(--ogauth-color-primary);color:var(--ogauth-color-primary-text);font:inherit;font-weight:600;cursor:pointer;overflow:hidden;padding:0;display:grid;place-items:center}
.ogauth-avatar img{width:100%;height:100%;object-fit:cover}
.ogauth-menu{position:absolute;right:0;top:calc(100% + 6px);min-width:220px;background:var(--ogauth-color-background);border:1px solid var(--ogauth-color-border);border-radius:var(--ogauth-radius);padding:6px;z-index:50;box-shadow:0 8px 24px rgba(15,23,42,.12)}
.ogauth-menu-header{padding:8px 10px;font-size:13px;border-bottom:1px solid var(--ogauth-color-border);margin-bottom:6px;overflow-wrap:anywhere}
.ogauth-menu-name{font-weight:600;font-size:14px}
.ogauth-menu-item{display:block;width:100%;text-align:left;font:inherit;font-size:14px;color:inherit;background:none;border:0;border-radius:calc(var(--ogauth-radius) - 2px);padding:8px 10px;cursor:pointer}
.ogauth-menu-item:hover{background:rgba(100,116,139,.12)}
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
  for (const a of appearances) {
    if (!a) continue;
    if (a.className) classes.push(a.className);
    for (const [key, value] of Object.entries(a.variables ?? {})) {
      const name = variableNames[key as keyof typeof variableNames];
      if (name && value) style[name] = value;
    }
  }
  return { className: classes.join(" "), style };
}
