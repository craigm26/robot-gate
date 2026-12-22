/**
 * Sends pages to the glasses, one at a time.
 *
 * Nothing changed: nothing is sent. Only text changed: the text is replaced in place. A new page
 * shape: the page is rebuilt. When the glasses refuse, it tries once more, and then the phone page
 * says that the glasses show an old page. It tries again when the page changes, or after 10 seconds.
 */
import { StartUpPageCreateResult, TextContainerUpgrade, type EvenAppBridge } from "@evenrealities/even_hub_sdk";
import { rebuildPage, startupPage, textParts, type RenderedPage } from "./hud-layout.ts";

type Bridge = Pick<EvenAppBridge, "createStartUpPageContainer" | "rebuildPageContainer" | "textContainerUpgrade">;
const ANSWER_LIMIT_MS = 5000;
const AGAIN_AFTER_MS = 10000;

const shapeOf = (p: RenderedPage): string => JSON.stringify([p.items ?? null, p.lab]);
const keyOf = (p: RenderedPage): string => JSON.stringify(p);

async function took(call: Promise<boolean>): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), ANSWER_LIMIT_MS);
  });
  try {
    return (await Promise.race([call, limit])) === true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export class LensSender {
  private readonly bridge: Bridge;
  private readonly onResult: () => void;
  private readonly now: () => number;
  private started = false;
  private busy = false;
  private want: RenderedPage | null = null;
  private refusedKey = "";
  private refusedAt = 0;
  /** The last page the glasses took, and when. */
  shown: RenderedPage | null = null;
  shownAt: Date | null = null;
  /** The glasses did not take the newest page. */
  refused = false;
  /** The page on the glasses is not known: build it again. */
  private stale = false;

  constructor(bridge: Bridge, onResult: () => void, now: () => number = () => Date.now()) {
    this.bridge = bridge;
    this.onResult = onResult;
    this.now = now;
  }

  /** The glasses came back, or the app did: what they show now is not known. */
  forget(): void {
    this.stale = true;
    this.refusedKey = "";
  }

  async show(page: RenderedPage): Promise<void> {
    this.want = page;
    if (this.busy) return;
    this.busy = true;
    try {
      while (this.want) {
        const next: RenderedPage = this.want;
        this.want = null;
        await this.send(next);
      }
    } finally {
      this.busy = false;
    }
  }

  private async send(page: RenderedPage): Promise<void> {
    const key = keyOf(page);
    if (!this.stale && !this.refused && this.shown && keyOf(this.shown) === key) return;
    if (key === this.refusedKey && this.now() - this.refusedAt < AGAIN_AFTER_MS) return;
    this.stale = false;
    // The second try always builds the whole page: the text on the glasses may be half changed.
    const ok = (await this.first(page)) || (await took(this.bridge.rebuildPageContainer(rebuildPage(page))));
    if (ok) {
      this.started = true;
      this.shown = page;
      this.shownAt = new Date(this.now());
      this.refusedKey = "";
    } else {
      this.refusedKey = key;
      this.refusedAt = this.now();
    }
    this.refused = !ok;
    this.onResult();
  }

  private async first(page: RenderedPage): Promise<boolean> {
    // After a refusal the glasses may have dropped the app's page: then only a new start page works.
    if (!this.started || this.refused) {
      return took(
        this.bridge
          .createStartUpPageContainer(startupPage(page))
          .then((r) => r === StartUpPageCreateResult.success),
      );
    }
    if (!this.shown || shapeOf(this.shown) !== shapeOf(page)) {
      return took(this.bridge.rebuildPageContainer(rebuildPage(page)));
    }
    const old = textParts(this.shown);
    for (const part of textParts(page)) {
      const same = old.find((o) => o.containerID === part.containerID)?.content === part.content;
      if (!same && !(await took(this.bridge.textContainerUpgrade(new TextContainerUpgrade(part))))) return false;
    }
    return true;
  }
}
