import { useEffect, useId, useRef, useState } from "react";

import { useOgAuthContext, useSession, useStrings, useUser } from "../context";
import { rootProps, type Appearance } from "../styles";

export interface UserButtonProps {
  /** Called after the user signs out. */
  onSignedOut?: () => void;
  /** Adds "Manage account" to the menu, e.g. to open a page with <UserProfile />. */
  onManageAccount?: () => void;
  appearance?: Appearance;
}

/** The signed-in user's avatar, with a menu to sign out. Renders nothing when signed out. */
export function UserButton({ onSignedOut, onManageAccount, appearance }: UserButtonProps) {
  const { appearance: inherited } = useOgAuthContext();
  const t = useStrings();
  const { user } = useUser();
  const { signOut } = useSession();
  const [open, setOpen] = useState(false);
  const container = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (!container.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        trigger.current?.focus();
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  if (!user) return null;
  const name = user.display_name ?? user.email;
  const root = rootProps(inherited, appearance);

  return (
    <div {...root} className={`${root.className} ogauth-userbutton`} ref={container}>
      <button
        ref={trigger}
        type="button"
        className="ogauth-avatar"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={t.accountMenu(name)}
        onClick={() => setOpen(!open)}
      >
        {user.avatar_url ? <img src={user.avatar_url} alt="" /> : name.charAt(0).toUpperCase()}
      </button>
      {open && (
        <div id={menuId} role="menu" className="ogauth-menu">
          <div className="ogauth-menu-header">
            {user.display_name && <div className="ogauth-menu-name">{user.display_name}</div>}
            <div>{user.email}</div>
          </div>
          {onManageAccount && (
            <button
              type="button"
              role="menuitem"
              className="ogauth-menu-item"
              onClick={() => {
                setOpen(false);
                onManageAccount();
              }}
            >
              {t.manageAccount}
            </button>
          )}
          <button
            type="button"
            role="menuitem"
            className="ogauth-menu-item"
            onClick={() => {
              setOpen(false);
              void signOut().then(() => onSignedOut?.());
            }}
          >
            {t.signOut}
          </button>
        </div>
      )}
    </div>
  );
}
