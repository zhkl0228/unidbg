#import <Foundation/Foundation.h>
#import <Network/Network.h>
#import <net/if.h>

// A monitor tells once, when it starts, that the device is in a WiFi network, as SystemConfiguration does. That never changes.
// What a device answers was sampled with macOS.

#pragma clang diagnostic ignored "-Wunguarded-availability-new"

@interface NWConcrete_nw_interface : NSObject <OS_nw_interface>
@end

@implementation NWConcrete_nw_interface
@end

@interface NWConcrete_nw_path : NSObject <OS_nw_path> {
@public
  BOOL satisfied;
}
@end

@implementation NWConcrete_nw_path
- (BOOL)isEqual:(id)object {
  return [object isKindOfClass:[NWConcrete_nw_path class]] && ((NWConcrete_nw_path *) object)->satisfied == satisfied;
}
- (NSUInteger)hash {
  return satisfied;
}
- (NSString *)description {
  return satisfied ? @"satisfied (Path is satisfied), interface: en0, ipv4, dns, uses wifi" : @"unsatisfied (No network route)";
}
@end

static BOOL isSatisfied(nw_path_t path) {
  return ((NWConcrete_nw_path *) path)->satisfied;
}

nw_path_status_t nw_path_get_status(nw_path_t path) {
  return isSatisfied(path) ? nw_path_status_satisfied : nw_path_status_unsatisfied;
}

nw_path_unsatisfied_reason_t nw_path_get_unsatisfied_reason(nw_path_t path) {
  return nw_path_unsatisfied_reason_not_available;
}

bool nw_path_uses_interface_type(nw_path_t path, nw_interface_type_t type) {
  return isSatisfied(path) && type == nw_interface_type_wifi;
}

void nw_path_enumerate_interfaces(nw_path_t path, nw_path_enumerate_interfaces_block_t block) {
  if (isSatisfied(path)) {
    NWConcrete_nw_interface *interface = [[NWConcrete_nw_interface alloc] init];
    block(interface);
    [interface release];
  }
}

bool nw_path_is_equal(nw_path_t path, nw_path_t other) {
  return [path isEqual:other];
}

bool nw_path_is_expensive(nw_path_t path) {
  return false;
}

bool nw_path_is_constrained(nw_path_t path) {
  return false;
}

bool nw_path_has_ipv4(nw_path_t path) {
  return isSatisfied(path);
}

bool nw_path_has_ipv6(nw_path_t path) {
  return false;
}

bool nw_path_has_dns(nw_path_t path) {
  return isSatisfied(path);
}

nw_interface_type_t nw_interface_get_type(nw_interface_t interface) {
  return nw_interface_type_wifi;
}

const char *nw_interface_get_name(nw_interface_t interface) {
  return "en0";
}

uint32_t nw_interface_get_index(nw_interface_t interface) {
  return if_nametoindex("en0");
}

@interface NWConcrete_nw_path_monitor : NSObject <OS_nw_path_monitor> {
@public
  NWConcrete_nw_path *path;
  dispatch_queue_t queue;
  nw_path_monitor_update_handler_t update;
  nw_path_monitor_cancel_handler_t cancel;
  BOOL cancelled;
}
@end

@implementation NWConcrete_nw_path_monitor
- (void)dealloc {
  [path release];
  if (queue) {
    dispatch_release(queue);
  }
  [update release];
  [cancel release];
  [super dealloc];
}
@end

static nw_path_monitor_t createMonitor(BOOL satisfied) {
  NWConcrete_nw_path_monitor *monitor = [[NWConcrete_nw_path_monitor alloc] init];
  monitor->path = [[NWConcrete_nw_path alloc] init];
  monitor->path->satisfied = satisfied;
  return monitor;
}

nw_path_monitor_t nw_path_monitor_create() {
  return createMonitor(YES);
}

nw_path_monitor_t nw_path_monitor_create_with_type(nw_interface_type_t type) {
  return createMonitor(type == nw_interface_type_wifi);
}

void nw_path_monitor_prohibit_interface_type(nw_path_monitor_t monitor, nw_interface_type_t type) {
  if (type == nw_interface_type_wifi) {
    ((NWConcrete_nw_path_monitor *) monitor)->path->satisfied = NO;
  }
}

void nw_path_monitor_set_queue(nw_path_monitor_t ref, dispatch_queue_t queue) {
  NWConcrete_nw_path_monitor *monitor = (NWConcrete_nw_path_monitor *) ref;
  dispatch_retain(queue);
  if (monitor->queue) {
    dispatch_release(monitor->queue);
  }
  monitor->queue = queue;
}

void nw_path_monitor_set_update_handler(nw_path_monitor_t ref, nw_path_monitor_update_handler_t handler) {
  NWConcrete_nw_path_monitor *monitor = (NWConcrete_nw_path_monitor *) ref;
  [monitor->update release];
  monitor->update = [handler copy];
}

void nw_path_monitor_set_cancel_handler(nw_path_monitor_t ref, nw_path_monitor_cancel_handler_t handler) {
  NWConcrete_nw_path_monitor *monitor = (NWConcrete_nw_path_monitor *) ref;
  [monitor->cancel release];
  monitor->cancel = [handler copy];
}

void nw_path_monitor_start(nw_path_monitor_t ref) {
  NWConcrete_nw_path_monitor *monitor = (NWConcrete_nw_path_monitor *) ref;
  dispatch_async(monitor->queue, ^{ // which keeps the monitor
    if (monitor->update && !monitor->cancelled) {
      monitor->update(monitor->path);
    }
  });
}

void nw_path_monitor_cancel(nw_path_monitor_t ref) {
  NWConcrete_nw_path_monitor *monitor = (NWConcrete_nw_path_monitor *) ref;
  monitor->cancelled = YES;
  dispatch_async(monitor->queue, ^{
    if (monitor->cancel) {
      monitor->cancel();
    }
  });
}

#undef nw_retain
void *nw_retain(void *object) {
  return [(id) object retain];
}

#undef nw_release
void nw_release(void *object) {
  [(id) object release];
}
