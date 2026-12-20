import { EmailCodeDurableObject } from "../model/EmailCodeDurableObject";
import { UserDurableObject } from "../model/UserDurableObject";

/** Bare subclass, the way a host binds the library class. */
export class TestUserDurableObject extends UserDurableObject { }

export class TestEmailCodeDurableObject extends EmailCodeDurableObject { }

export default {
  async fetch(): Promise<Response> {
    return new Response("lib-cf test worker");
  },
} satisfies ExportedHandler<Env>;
