type Control = Pick<HTMLElement, "hidden" | "addEventListener" | "focus">;

type ResumeControls = {
  banner: Pick<HTMLElement, "addEventListener">;
  resume: Control;
  confirm: Control;
  cancel: Control;
  prompt: Pick<HTMLElement, "hidden">;
  onConfirm: () => void;
};

export function relayResumeConfirmation(controls: ResumeControls) {
  let halted = false;
  let asking = false;
  const sync = () => {
    controls.resume.hidden = !halted || asking;
    controls.confirm.hidden = controls.cancel.hidden = controls.prompt.hidden = !halted || !asking;
  };
  const keepPaused = () => {
    asking = false;
    sync();
    controls.resume.focus();
  };
  controls.resume.addEventListener("click", () => {
    if (!halted) return;
    asking = true;
    sync();

    controls.cancel.focus();
  });
  controls.cancel.addEventListener("click", keepPaused);
  controls.confirm.addEventListener("click", () => {
    if (!halted || !asking) return;
    asking = false;
    sync();
    controls.onConfirm();
  });
  controls.banner.addEventListener("keydown", (event) => {
    if (!asking || (event as KeyboardEvent).key !== "Escape") return;
    event.preventDefault();
    keepPaused();
  });
  return {
    render(isHalted: boolean) {
      halted = isHalted;
      if (!halted) asking = false;
      sync();
    },
  };
}
