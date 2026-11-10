import { useId } from "react";

import { useOgAuthContext, useOrganization, useStrings } from "../context";
import { rootProps, type Appearance } from "../styles";

/** Lets the user choose which organization the session acts for. Renders nothing if they belong to none. */
export function OrganizationSwitcher({ appearance }: { appearance?: Appearance }) {
  const { appearance: inherited } = useOgAuthContext();
  const t = useStrings();
  const { orgId, organizations, isLoading, switchTo } = useOrganization();
  const id = useId();
  if (organizations.length === 0) return null;
  return (
    <div {...rootProps(inherited, appearance)}>
      <div className="ogauth-field">
        <label className="ogauth-label" htmlFor={id}>
          {t.switchOrganization}
        </label>
        <select id={id} className="ogauth-input" disabled={isLoading} value={orgId ?? ""} onChange={(e) => void switchTo(e.target.value || null)}>
          <option value="">{t.personalAccount}</option>
          {organizations.map((o) => (
            <option key={o.organization.id} value={o.organization.id}>
              {o.organization.name}
            </option>
          ))}
        </select>
      </div>
    </div>
  );
}
