# ALEF SDK Brand Guide

This guide defines the ALEF logo mark and the shared design of the login elements shipped by the ALEF SDKs. It applies to every SDK that renders a sign-in UI component.

## Logo mark

The canonical logo lives in [`brand/alef-mark.svg`](brand/alef-mark.svg) (with a PNG copy at `brand/alef-mark.png`). Do not redraw, recolor, rotate, or outline it.

| Element | Value |
| --- | --- |
| Shape | Rounded square, corner radius 100 / 512 (about 20%) |
| Green field | `#4CA36C` |
| Vertical hooked stroke | `#FFFFFF`, rounded caps |
| Gold dot | `#E3AB41` |

- Use the mark at 20–32 px in buttons and badges, and 40–48 px in profile cards.
- Keep clear space around the mark of at least one quarter of its size.
- On dark surfaces the mark keeps its green field; do not invert it to white.
- Always hide the decorative mark from assistive technology (`aria-hidden="true"`, `alt=""`, `accessibilityElementsHidden`, `excludeFromSemantics`), because the adjacent label or profile name carries the meaning.

## Color and typography tokens

| Token | Value | Use |
| --- | --- | --- |
| Brand green | `#4CA36C` | Primary sign-in/continue action, ALEF ID badge, hover border |
| Brand green (pressed/hover) | `#3D8A59` | Continue action hover |
| Gold | `#E3AB41` | Focus ring accent |
| Ink | `#17142B` | Light-theme text, dark-theme surface |
| Border | `#CBC6D9` | Light-theme outline, dividers |
| Muted text | `#5B5670` (light) / `#C9C4DD` (dark) | Secondary profile line |
| Surface | `#FFFFFF` (light) / `#17142B` (dark) | Button and profile card background |

Use the host application's font family (`font: inherit`) for button and profile text. Keep weights at 600–700 and line height around 1.2–1.3.

## Login element anatomy

### 1. Checking / loading

While ALEF ID session or profile restoration is in progress, keep the sign-in button visible, disabled, and busy (`aria-busy="true"` / `accessibilityState.busy`). Announce the pending state to screen readers.

### 2. Signed out

A native button with:

- the ALEF logo mark followed by **Continue with ALEF** (React, React Native, WordPress) or **Continue with ALEF ID** (Vue, Flutter);
- a minimum 44 px (48 pt on React Native) target;
- disabled/busy styling and a visible keyboard focus ring;
- optional light/dark theme and `sm`/`md`/`lg` sizing (React) matching the tokens above.

### 3. Signed in

When the SDK knows the user has an ALEF ID session, replace the sign-in button with a profile card (`role="group"`, accessible label **ALEF ID profile**):

- avatar: the profile `picture` when present, otherwise initials derived from the display name;
- display name resolved in this order: `name` → `preferred_username` → `email` → `sub`, falling back to "ALEF ID user" when no profile is loaded yet;
- secondary line: `email` or `preferred_username` when it differs from the display name, plus **Signed in with ALEF ID**;
- an **ALEF ID** badge with a small logo mark;
- primary action **Continue as {name}** that calls the host application's continue hook with the profile;
- optional **Sign out** action that performs the SDK's `logout()`.

### 4. Accessibility and motion

- Use real `<button>` / `Pressable` / `ElevatedButton` semantics, never clickable containers.
- Keep the accessible name stable while busy; expose busy state separately.
- Render login/profile errors in a linked `role="alert"` element (or the SDK's error callback) without echoing provider payloads or tokens.
- Respect `prefers-reduced-motion` (disable non-essential transitions).
- Maintain at least 4.5:1 contrast for text and 3:1 for interactive borders/focus indicators.

## Per-SDK implementation

| SDK | Element | Logo implementation |
| --- | --- | --- |
| `@alef/react-id` | `LoginButton` (exports `AlefMark`) | Inline SVG in `src/LoginButton.tsx` |
| `@alef/vue-id` | `Login` / `ALEFLogin` | Inline SVG in `src/Login.ts`, styles in `style.css` |
| `@alef/react-native-id` | `ContinueWithAlefButton` | Bundled PNG `assets/alef-mark.png` rendered with `Image` |
| Flutter `alef_id` | `AlefLoginButton` | `CustomPainter` in `lib/src/widgets.dart` |
| WordPress `alef-id-login` | Button shortcode/block markup | Inline SVG in `src/WordPress/Button.php`, styles in `assets/alef-id-login.css` |

SDKs without a shipped UI component (Android, iOS, PHP, Laravel, Python, Node.js) should use the mark from `brand/` in their own branded sign-in buttons; see each README for an example.
