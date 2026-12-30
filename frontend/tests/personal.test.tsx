import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LoginForm } from "../src/components/LoginForm";
import { PersonalKey } from "../src/components/PersonalKey";
import { apiFetch } from "../src/lib/api";

vi.mock("../src/lib/api", () => ({
  apiFetch: vi.fn(),
  API_BASE_URL: "https://api.example.org",
}));
afterEach(() => {
  vi.resetAllMocks();
});

it("offers Google sign-in without the admin password form", async () => {
  vi.mocked(apiFetch).mockResolvedValue({ google: true });
  render(<LoginForm onSuccess={vi.fn()} />);
  expect(
    await screen.findByRole("link", { name: "Sign in with Google" }),
  ).toHaveAttribute(
    "href",
    "https://api.example.org/api/v1/auth/google/sign-in",
  );
  expect(screen.queryByLabelText("Password")).toBeNull();
});

it("clears the key field and never prepopulates it after sign-in", async () => {
  vi.mocked(apiFetch)
    .mockResolvedValueOnce({ configured: false })
    .mockResolvedValue({ configured: true });
  const view = render(<PersonalKey address="alice@example.org" />);
  const input = screen.getByLabelText("Your Gemini API key");
  await waitFor(() => expect(input).toBeEnabled());
  fireEvent.change(input, { target: { value: "sample-key-123456789012345" } });
  fireEvent.click(screen.getByText("Verify and save"));
  expect(await screen.findByText("Key saved")).toBeInTheDocument();
  expect(input).toHaveValue("");
  view.unmount();
  render(<PersonalKey address="alice@example.org" />);
  expect(await screen.findByLabelText("Replace Gemini API key")).toHaveValue(
    "",
  );
  expect(screen.getByRole("button", { name: "Remove key" })).toBeEnabled();
});
