import { expect, test } from "@playwright/test";
import { confirmRecoveryKey, MASTER, openPage, RECOVERY, unlock } from "./harness.js";

const unlockHeading = (page) => page.getByRole("heading", { level: 1, name: "Unlock your vault" });

test("a wrong password shows the message and stays locked", async ({ page }) => {
  await openPage(page, {});
  await expect(unlockHeading(page)).toBeVisible();
  await page.getByLabel("Master password").fill("not the right password");
  await page.getByRole("button", { name: "Unlock" }).click();

  await expect(page.getByText("That password is not right. Wait 1 s to try again.")).toBeVisible();
  await expect(unlockHeading(page)).toBeVisible();
  await expect(page.getByLabel("Master password")).toBeFocused();
  await expect(page.getByLabel("Master password")).toHaveValue("");
});

test("an empty password asks for one", async ({ page }) => {
  await openPage(page, {});
  await page.getByRole("button", { name: "Unlock" }).click();
  await expect(page.getByText("Enter your master password.")).toBeVisible();
});

test("the right password opens the vault", async ({ page }) => {
  await openPage(page, {});
  await unlock(page);
  await expect(page.getByRole("row", { name: /API_TOKEN/ })).toBeVisible();
  await expect(unlockHeading(page)).toBeHidden();
});

test("a wrong recovery key is refused; the right one opens the vault", async ({ page }) => {
  await openPage(page, { recovery: true });
  await page.getByRole("button", { name: "Forgot it? Use the recovery key" }).click();
  const heading = page.getByRole("heading", { level: 1, name: "Use your recovery key" });
  await expect(heading).toBeVisible();

  const newPassword = "a brand new master password";
  const fill = async (key) => {
    await page.getByLabel("Recovery key", { exact: true }).fill(key);
    await page.getByLabel("New master password", { exact: true }).fill(newPassword);
    await page.getByLabel("Confirm new master password").fill(newPassword);
    await page.getByRole("button", { name: "Recover vault" }).click();
  };

  await fill("AAAA-BBBB-CCCC-DDDD");
  await expect(page.getByText("That recovery key does not open this vault.")).toBeVisible();

  await fill(RECOVERY.toLowerCase().replaceAll("-", " "));
  // Recovery hands out a fresh key that must be typed back.
  await confirmRecoveryKey(page);
  await expect(page.getByRole("heading", { level: 1, name: "default" })).toBeVisible();
  expect(await page.evaluate(() => window.__fake.master)).toBe(newPassword);
});

test("back from the recovery screen returns to unlock", async ({ page }) => {
  await openPage(page, {});
  await page.getByRole("button", { name: "Forgot it? Use the recovery key" }).click();
  await page.getByRole("button", { name: "Back to unlock" }).click();
  await expect(unlockHeading(page)).toBeVisible();
  await page.getByLabel("Master password").fill(MASTER);
  await page.getByRole("button", { name: "Unlock" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "default" })).toBeVisible();
});
