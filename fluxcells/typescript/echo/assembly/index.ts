// TypeScript / AssemblyScript Echo Reference Fluxcell for SpectraFlux
// Built on the official @spectraflux/sdk

import {
  Fluxcell,
  FluxcellMetadata,
  HttpRequest,
  HttpResponse,
  RouteMeta,
  EventContext,
  TelemetryBuffer,
  DeduplicationBuffer,
  CausalGuard,
  CausalVerdict,
  publish,
  registerFluxcell,
} from "@spectraflux/sdk/assembly/index";

const telemetry = new TelemetryBuffer(100);
const causalGuard = new CausalGuard(1000);
const dedup = new DeduplicationBuffer<string>(1000);

export class EchoFluxcell extends Fluxcell {
  metadata(): FluxcellMetadata {
    return new FluxcellMetadata("0.1.0", "TypeScript Echo Reference Fluxcell");
  }

  routes(): RouteMeta[] {
    return [
      RouteMeta.get("/echo", "Echo message from query string"),
      RouteMeta.post("/echo", "Echo message from JSON body"),
      RouteMeta.get("/status", "Echo fluxcell health and status"),
    ];
  }

  subscriptions(): string[] {
    return [
      "echo.request",
      "mutation.echo",
    ];
  }

  handleHttp(req: HttpRequest): HttpResponse {
    telemetry.recordProcessed();

    const path = req.path;
    const cleanPath = path.indexOf("?") != -1 ? path.substring(0, path.indexOf("?")) : path;

    if (cleanPath == "/status") {
      return HttpResponse.json('{"status":"ok","fluxcell":"echo_ts"}');
    }

    if (cleanPath == "/echo") {
      let message = "";

      // 1. Try extracting message from query string
      const qIdx = path.indexOf("?message=");
      if (qIdx != -1) {
        let mEnd = path.indexOf("&", qIdx + 9);
        if (mEnd == -1) mEnd = path.length;
        message = path.substring(qIdx + 9, mEnd);
      }

      // 2. Try extracting message from request body
      if (message.length == 0 && req.body.length > 0) {
        const body = req.body;
        const mIdx = body.indexOf('"message":');
        if (mIdx != -1) {
          const start = body.indexOf('"', mIdx + 10);
          if (start != -1) {
            const end = body.indexOf('"', start + 1);
            if (end != -1) {
              message = body.substring(start + 1, end);
            }
          }
        }
      }

      if (message.length > 0) {
        telemetry.log("INFO", "Echoed message", message);
        return HttpResponse.json(
          '{"status":"ECHOED","message":"' + message + '"}'
        );
      }

      return HttpResponse.json(
        '{"error":"MISSING_MESSAGE","message":"Message parameter is required"}',
        400
      );
    }

    return HttpResponse.notFound("Endpoint not found: " + path);
  }

  handleEvent(event: EventContext): string {
    // 1. Monotonic Causal Guard
    if (event.hlc.length > 0) {
      const verdict = causalGuard.evaluateAndAdvance(event.topic, event.hlc);
      if (verdict == CausalVerdict.Duplicate || verdict == CausalVerdict.Stale) {
        telemetry.recordStale();
        return '{"status":"discarded","reason":"stale_or_duplicate_hlc"}';
      }
    }

    telemetry.recordProcessed();

    // 2. Outbound event publishing test
    publish("echo.dispatched", '{"event_id":"' + event.eventId + '"}');

    return '{"status":"ok","processed":true,"event_id":"' + event.eventId + '"}';
  }
}

registerFluxcell(new EchoFluxcell());

// Re-export C-ABI functions required by SpectraFlux Wasmtime host
export {
  allocate,
  deallocate,
  get_metadata,
  get_subscriptions,
  get_routes,
  handle_http,
  handle_event,
} from "@spectraflux/sdk/assembly/index";
