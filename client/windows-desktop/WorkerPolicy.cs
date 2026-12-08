namespace MarkoDesktop {
static class WorkerPolicy {
 public static string State(double age,double limit,bool exited,bool complete,double exitAge){if(age>=limit)return "timeout";if(!exited)return "running";if(complete)return "ready";return exitAge>=2?"eof-timeout":"draining";}
}
}
