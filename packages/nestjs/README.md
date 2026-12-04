# @promptshield-js/nestjs

NestJS module for [PromptShield](../../README.md): a guard for requests, an
interceptor for responses, decorators for per-route behaviour, and an
injectable service.

```ts
import { Body, Controller, Module, Post, UseGuards, UseInterceptors } from "@nestjs/common";
import {
  PromptShieldGuard,
  PromptShieldInterceptor,
  PromptShieldModule,
  ShieldInspect,
  SkipShield,
} from "@promptshield-js/nestjs";

@Controller("chat")
@UseGuards(PromptShieldGuard)
export class ChatController {
  @Post()
  @UseInterceptors(PromptShieldInterceptor)
  chat(@Body() body: { prompt: string }) {
    return { output: generate(body.prompt) };
  }

  @Post("health")
  @SkipShield()
  health() {
    return "ok";
  }
}

@Module({
  imports: [PromptShieldModule.forRoot({ config: { mode: "balanced" } })],
  controllers: [ChatController],
})
export class AppModule {}
```

- `PromptShieldModule.forRoot(options)` / `forRootAsync({ useFactory, inject, imports })`;
  global by default.
- `@ShieldInspect({ extract })` customises which request fields are inspected.
- `PromptShieldService` gives direct access to the shield.

Peer dependencies: `@nestjs/common` and `@nestjs/core` ≥ 10, `reflect-metadata`,
`rxjs`. MIT licence.
