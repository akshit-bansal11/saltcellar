import { expect, test } from "@playwright/test";
import { openVault } from "./harness.js";

// Each case: the control that opens the dialog, the dialog, and where focus must land inside.
const CASES = [
  {
    name: "generator",
    trigger: (page) => page.getByRole("button", { name: "Generator", exact: true }),
    title: "Password generator",
    first: (dialog) => dialog.getByRole("button", { name: "Regenerate" }),
  },
  {
    name: "settings",
    trigger: (page) => page.getByRole("button", { name: "Settings", exact: true }),
    title: "Settings",
    first: (dialog) => dialog.getByRole("button", { name: "Close" }),
  },
  {
    name: "new project",
    trigger: (page) => page.getByRole("button", { name: "New project" }),
    title: "New project",
    first: (dialog) => dialog.getByLabel("Project name"),
  },
  {
    name: "delete a key",
    trigger: (page) => page.getByRole("button", { name: "Delete API_TOKEN" }),
    title: "Delete API_TOKEN?",
    first: (dialog) => dialog.getByRole("button", { name: "Cancel" }),
    // A cancelled delete puts focus on the key's row, which is where the person was.
    returns: (page) => page.getByRole("row", { name: /API_TOKEN/ }),
  },
];

for (const { name, trigger, title, first, returns = trigger } of CASES) {
  test(`${name}: focus moves in on open and back to the trigger on Escape`, async ({ page }) => {
    await openVault(page);
    const opener = trigger(page);
    await opener.focus();
    await page.keyboard.press("Enter");

    const dialog = page.getByRole("dialog", { name: title });
    await expect(dialog).toBeVisible();
    await expect(first(dialog)).toBeFocused();

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(returns(page)).toBeFocused();
  });
}

test("a dialog opened by a shortcut returns focus to where it was", async ({ page }) => {
  await openVault(page);
  const where = page.getByRole("heading", { level: 1, name: "default" });
  await expect(where).toBeFocused();

  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "Command palette" });
  await expect(page.getByRole("combobox", { name: "Type a command" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(where).toBeFocused();
});

test("Use as new value fills and focuses the value field", async ({ page }) => {
  await openVault(page);
  await page.getByRole("button", { name: "Generate a password" }).click();
  const dialog = page.getByRole("dialog", { name: "Password generator" });
  await expect(dialog.getByText(/^Strength: \d+ bits/)).toBeVisible();
  await dialog.getByRole("button", { name: "Use as new value" }).click();

  await expect(dialog).toBeHidden();
  const form = page.getByRole("form", { name: "Add a key" });
  await expect(form.getByLabel("Value", { exact: true })).toHaveValue(/^Xk7#/);
  // The value field keeps focus; closing the dialog must not hand it back to the trigger.
  await expect(form.getByLabel("Value", { exact: true })).toBeFocused();
});
