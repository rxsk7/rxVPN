import worker from "./worker.mjs";
import avatar from "./avatar.jpg";
import welcome from "./welcome.jpg";

export default {
  fetch(request, env) {
    return worker.fetch(request, Object.assign(Object.create(env), { avatar, welcome }));
  }
};
