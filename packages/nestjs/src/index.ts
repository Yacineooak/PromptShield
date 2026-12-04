import {
  BadRequestException,
  Inject,
  Injectable,
  Module,
  SetMetadata,
  type CallHandler,
  type CanActivate,
  type DynamicModule,
  type ExecutionContext,
  type InjectionToken,
  type ModuleMetadata,
  type NestInterceptor,
  type OptionalFactoryDependency,
  type Provider,
} from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import {
  PromptShield,
  type InspectionResult,
  type InspectSegmentInput,
  type Principal,
  type PromptShieldConfigInput,
  type PromptShieldDependencies,
} from "@promptshield-js/core";
import {
  applySanitizedRequest,
  applySanitizedResponse,
  blockedErrorBody,
  ChatCompletionRequestSchema,
  ChatCompletionResponseSchema,
  messagesToSegments,
  responseToSegments,
} from "@promptshield-js/openai-compatible";
import { from, mergeMap, type Observable } from "rxjs";

export const PROMPTSHIELD = Symbol.for("promptshield.instance");
export const PROMPTSHIELD_OPTIONS = Symbol.for("promptshield.options");
const INSPECT_METADATA = "promptshield:inspect";
const SKIP_METADATA = "promptshield:skip";

export interface PromptShieldModuleOptions {
  config?: PromptShieldConfigInput;
  deps?: PromptShieldDependencies;
  /** Provide an existing instance instead of config/deps. */
  shield?: PromptShield;
  /** Register globally (default true). */
  global?: boolean;
  principal?: (request: unknown) => Principal | undefined;
}

export interface PromptShieldModuleAsyncOptions extends Pick<ModuleMetadata, "imports"> {
  useFactory: (...args: never[]) => PromptShieldModuleOptions | Promise<PromptShieldModuleOptions>;
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
  global?: boolean;
}

export interface ShieldInspectOptions {
  /** Custom extraction from the HTTP request. */
  extract?: (request: {
    body?: unknown;
    headers?: Record<string, unknown>;
  }) => InspectSegmentInput[] | null | undefined;
}

/** Route/controller decorator configuring extraction. */
export const ShieldInspect = (
  options: ShieldInspectOptions = {},
): MethodDecorator & ClassDecorator => SetMetadata(INSPECT_METADATA, options);
/** Opt a route out of inspection (e.g. health checks). */
export const SkipShield = (): MethodDecorator & ClassDecorator => SetMetadata(SKIP_METADATA, true);

type HttpRequest = {
  body?: unknown;
  headers?: Record<string, unknown>;
  promptshield?: InspectionResult;
};

function defaultExtract(body: unknown): InspectSegmentInput[] | null {
  const chat = ChatCompletionRequestSchema.safeParse(body);
  if (chat.success) return messagesToSegments(chat.data.messages);
  if (body && typeof body === "object") {
    for (const k of ["prompt", "input", "query", "question", "message"]) {
      const v = (body as Record<string, unknown>)[k];
      if (typeof v === "string") return [{ id: k, content: v, source: "user" }];
    }
  }
  return null;
}

@Injectable()
export class PromptShieldService {
  constructor(@Inject(PROMPTSHIELD) readonly shield: PromptShield) {}

  inspect(...args: Parameters<PromptShield["inspect"]>): ReturnType<PromptShield["inspect"]> {
    return this.shield.inspect(...args);
  }

  inspectOutput(
    ...args: Parameters<PromptShield["inspectOutput"]>
  ): ReturnType<PromptShield["inspectOutput"]> {
    return this.shield.inspectOutput(...args);
  }

  validateToolCall(
    ...args: Parameters<PromptShield["validateToolCall"]>
  ): ReturnType<PromptShield["validateToolCall"]> {
    return this.shield.validateToolCall(...args);
  }
}

/**
 * Guard: inspects the request body before the handler runs. Blocked requests
 * raise a 400 with an OpenAI-style error body; sanitized content replaces the
 * body when redaction applies.
 */
@Injectable()
export class PromptShieldGuard implements CanActivate {
  constructor(
    @Inject(PROMPTSHIELD) private readonly shield: PromptShield,
    @Inject(Reflector) private readonly reflector: Reflector,
    @Inject(PROMPTSHIELD_OPTIONS) private readonly options: PromptShieldModuleOptions,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (context.getType() !== "http") return true;
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(SKIP_METADATA, targets)) return true;
    const opts =
      this.reflector.getAllAndOverride<ShieldInspectOptions | undefined>(
        INSPECT_METADATA,
        targets,
      ) ?? {};
    const req = context.switchToHttp().getRequest<HttpRequest>();
    const segments = opts.extract ? opts.extract(req) : defaultExtract(req.body);
    if (!segments?.length) return true;
    const conv = req.headers?.["x-conversation-id"];
    const principal = this.options.principal?.(req);
    const result = await this.shield.inspect(
      { segments },
      {
        ...(typeof conv === "string" ? { conversationId: conv.slice(0, 128) } : {}),
        ...(principal ? { principal } : {}),
      },
    );
    req.promptshield = result;
    if (!result.allowed) {
      const message =
        result.segments.find((s) => !s.decision.allowed)?.enforcement.message ??
        "Request blocked by security policy";
      throw new BadRequestException(blockedErrorBody(result, message));
    }
    if (result.sanitized.some((s) => s.modified)) {
      const chat = ChatCompletionRequestSchema.safeParse(req.body);
      if (chat.success) req.body = applySanitizedRequest(chat.data, result);
    }
    return true;
  }
}

/** Interceptor: inspects OpenAI-compatible or `{ output }` responses before they are sent. */
@Injectable()
export class PromptShieldInterceptor implements NestInterceptor {
  constructor(@Inject(PROMPTSHIELD) private readonly shield: PromptShield) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const req = context.switchToHttp().getRequest<HttpRequest>();
    const requestId = req.promptshield?.requestId;
    return next.handle().pipe(
      mergeMap((body: unknown) =>
        from(
          (async () => {
            const chat = ChatCompletionResponseSchema.safeParse(body);
            if (chat.success) {
              const out = await this.shield.inspectOutput(
                responseToSegments(chat.data).segments,
                requestId ? { requestId } : {},
              );
              if (!out.allowed)
                throw new BadRequestException(
                  blockedErrorBody(
                    out,
                    "Response withheld by security policy",
                    "promptshield_output_blocked",
                  ),
                );
              return applySanitizedResponse(chat.data, out);
            }
            const text =
              body && typeof body === "object"
                ? (body as Record<string, unknown>).output
                : undefined;
            if (typeof text !== "string") return body;
            const out = await this.shield.inspectOutput(text, requestId ? { requestId } : {});
            if (!out.allowed)
              throw new BadRequestException(
                blockedErrorBody(
                  out,
                  "Response withheld by security policy",
                  "promptshield_output_blocked",
                ),
              );
            return {
              ...(body as Record<string, unknown>),
              output: out.sanitized[0]?.content ?? text,
            };
          })(),
        ),
      ),
    );
  }
}

const exportsList = [
  PROMPTSHIELD,
  PROMPTSHIELD_OPTIONS,
  PromptShieldService,
  PromptShieldGuard,
  PromptShieldInterceptor,
];

@Module({})
export class PromptShieldModule {
  static forRoot(options: PromptShieldModuleOptions = {}): DynamicModule {
    const providers: Provider[] = [
      { provide: PROMPTSHIELD_OPTIONS, useValue: options },
      {
        provide: PROMPTSHIELD,
        useFactory: () =>
          options.shield ?? new PromptShield(options.config ?? {}, options.deps ?? {}),
      },
      PromptShieldService,
      PromptShieldGuard,
      PromptShieldInterceptor,
    ];
    return {
      module: PromptShieldModule,
      global: options.global ?? true,
      providers,
      exports: exportsList,
    };
  }

  static forRootAsync(options: PromptShieldModuleAsyncOptions): DynamicModule {
    const providers: Provider[] = [
      {
        provide: PROMPTSHIELD_OPTIONS,
        useFactory: options.useFactory,
        inject: options.inject ?? [],
      },
      {
        provide: PROMPTSHIELD,
        useFactory: async (opts: PromptShieldModuleOptions) => {
          const shield = opts.shield ?? new PromptShield(opts.config ?? {}, opts.deps ?? {});
          await shield.warmup();
          return shield;
        },
        inject: [PROMPTSHIELD_OPTIONS],
      },
      PromptShieldService,
      PromptShieldGuard,
      PromptShieldInterceptor,
    ];
    return {
      module: PromptShieldModule,
      global: options.global ?? true,
      imports: options.imports ?? [],
      providers,
      exports: exportsList,
    };
  }
}

export { PromptShield };
