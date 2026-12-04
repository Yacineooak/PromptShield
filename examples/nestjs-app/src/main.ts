/**
 * NestJS app: the guard inspects request bodies before handlers run; the
 * interceptor inspects (and redacts) what handlers return.
 *
 *   pnpm --filter @promptshield-examples/nestjs-app start
 *   curl -s localhost:3001/chat -H 'content-type: application/json' -d '{"prompt":"hello"}'
 *
 * Node's type stripping does not support decorators, so this example calls
 * the decorator functions explicitly instead of using `@` syntax; in a
 * regular Nest project you would write `@UseGuards(...)` and so on.
 */
import "reflect-metadata";
import { Body, Controller, Module, Post, UseGuards, UseInterceptors } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import {
  PromptShieldGuard,
  PromptShieldInterceptor,
  PromptShieldModule,
} from "promptshield-js/nestjs";

class ChatController {
  chat(body: { prompt: string }): { output: string } {
    // Stand-in for a model call; the interceptor redacts the fake key before it leaves.
    return { output: `Echo: ${body.prompt}. (debug: deploy key AKIAIOSFODNN7EXAMPLE)` };
  }
}

// Equivalent to @Controller("chat") @UseGuards(PromptShieldGuard) on the class,
// @Post() @UseInterceptors(PromptShieldInterceptor) and @Body() on the method.
Controller("chat")(ChatController);
UseGuards(PromptShieldGuard)(ChatController);
const method = Object.getOwnPropertyDescriptor(ChatController.prototype, "chat");
if (method) {
  Post()(ChatController.prototype, "chat", method);
  UseInterceptors(PromptShieldInterceptor)(ChatController.prototype, "chat", method);
  Body()(ChatController.prototype, "chat", 0);
}

class AppModule {}
Module({
  imports: [PromptShieldModule.forRoot({ config: { mode: "balanced" } })],
  controllers: [ChatController],
})(AppModule);

const app = await NestFactory.create(AppModule, { logger: ["error", "warn"] });
await app.listen(3001, "127.0.0.1");
console.log("listening on http://127.0.0.1:3001");
