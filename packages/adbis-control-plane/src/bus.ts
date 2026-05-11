import type { Channel, EventBus } from "@bhaveshbhardwaj7/adbis-shared";
import { EventEmitter } from "node:events";

export class LocalEventBus implements EventBus {
  private emitter = new EventEmitter();

  constructor() {
    this.emitter.setMaxListeners(100);
  }

  publish(channel: Channel, payload: unknown): void {
    this.emitter.emit(channel, payload);
  }

  subscribe(channel: Channel, handler: (payload: unknown) => void): () => void {
    this.emitter.on(channel, handler);
    return () => {
      this.emitter.off(channel, handler);
    };
  }
}
