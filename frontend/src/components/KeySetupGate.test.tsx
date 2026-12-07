import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { brand } from "../config/brand";
import type { KeySetupResult } from "../lib/crypto/protocol";
import KeySetupGate from "./KeySetupGate";

const info: KeySetupResult = {
  created: true,
  tenantId: "6f2c8a2e-1111-4222-8333-444455556666",
  hpkeKeyAvailable: true,
  hpkePublicKeyB64: "AAAA",
  fingerprint: "ab12-cd34-ef56-7890",
  identityKey: '["quackxide-dev","user-1","6f2c8a2e-1111-4222-8333-444455556666"]',
  enrollment: "enrolled",
};

describe("KeySetupGate", () => {
  it("requires the acknowledgement before opening the drive", async () => {
    const user = userEvent.setup();
    const onAcknowledge = vi.fn();
    render(<KeySetupGate info={info} onAcknowledge={onAcknowledge} />);

    const open = screen.getByRole("button", { name: /open my encrypted drive/i });
    expect(open).toBeDisabled();

    await user.click(screen.getByRole("checkbox"));
    expect(open).toBeEnabled();
    await user.click(open);
    expect(onAcknowledge).toHaveBeenCalledOnce();
  });

  it("shows the device fingerprint and the configured brand", () => {
    render(<KeySetupGate info={info} onAcknowledge={vi.fn()} />);
    expect(screen.getByText(info.fingerprint!)).toBeInTheDocument();
    expect(
      screen.getByText(new RegExp(`including ${brand.publicName} support`)),
    ).toBeInTheDocument();
    expect(screen.queryByText(/could not load the encryption module/)).not.toBeInTheDocument();
  });

  it("warns when the device has no HPKE key", () => {
    render(
      <KeySetupGate
        info={{ ...info, hpkeKeyAvailable: false, hpkePublicKeyB64: null, fingerprint: null }}
        onAcknowledge={vi.fn()}
      />,
    );
    expect(screen.getByText(/could not load the encryption module/)).toBeInTheDocument();
    expect(screen.queryByText(/fingerprint/i)).not.toBeInTheDocument();
  });

  it("refuses a second device instead of offering to open the drive", () => {
    render(<KeySetupGate info={{ ...info, enrollment: "refused" }} onAcknowledge={vi.fn()} />);
    expect(screen.getByRole("alert")).toContainElement(
      screen.getByText(/keys are on another device/i),
    );
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("briefs a researcher on results and device loss before the first query", async () => {
    const user = userEvent.setup();
    const onAcknowledge = vi.fn();
    render(<KeySetupGate info={info} onAcknowledge={onAcknowledge} purpose="research" />);
    expect(screen.getByText("Query results open only on this device")).toBeInTheDocument();
    expect(screen.getByText(info.fingerprint!)).toBeInTheDocument();
    expect(screen.getByText(/not a result still on its way/)).toBeInTheDocument();
    expect(screen.queryByText(/encrypted drive/i)).not.toBeInTheDocument();
    const proceed = screen.getByRole("button", { name: "Continue to my datasets" });
    expect(proceed).toBeDisabled();
    await user.click(screen.getByRole("checkbox"));
    await user.click(proceed);
    expect(onAcknowledge).toHaveBeenCalledOnce();
  });

  it("refuses a researcher's second device, pointing to the original one", () => {
    render(<KeySetupGate info={{ ...info, enrollment: "refused" }} onAcknowledge={vi.fn()} purpose="research" />);
    expect(screen.getByRole("alert")).toHaveTextContent("run your queries from the original device");
    expect(screen.queryByRole("button")).toBeNull();
  });
});
