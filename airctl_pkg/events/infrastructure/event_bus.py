"""事件总线：同步进程内 Pub-Sub（Observer 模式）。

发布者只依赖总线接口与事件类型，订阅者只依赖事件类型；总线
不 import 任何业务模块，业务模块之间也不经总线互相 import——
模块解耦的边界就在这里：SSH、systemd、service 三个模块互不调用，
只向总线发布事件、只从总线订阅事件。

现在是同步进程内实现（单节点 Python stdlib）。多节点是未来的
传输层替换：把 EventBus 换成支持同一 subscribe/publish 接口的
分布式实现（消息队列 / NATS 之类），发布者与订阅者不用改——
见设计文档 §8.4。订阅者抛异常不中断其他订阅者（逐个捕获），
也不让发布者失败：事件是“通知”，不是“调用”。
"""
import threading


class EventBus:
    """同步进程内 pub-sub。

    subscribe(handler, kind=None)：kind 为 None 表示订阅全部事件；
    否则只收该 kind。返回订阅 token（unsubscribe 用）。
    publish(event)：按 kind 精确匹配 + 通配订阅依次调用，返回
    (delivered, failed)——delivered 是成功调用的订阅数。
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._subs = {}  # token -> (kind_or_None, handler)
        self._next_token = 0

    def subscribe(self, handler, kind=None):
        if not callable(handler):
            raise TypeError("订阅 handler 必须是可调用对象。")
        if kind is not None and not isinstance(kind, str):
            raise TypeError("订阅 kind 必须是字符串或 None。")
        with self._lock:
            self._next_token += 1
            token = self._next_token
            self._subs[token] = (kind, handler)
        return token

    def unsubscribe(self, token):
        with self._lock:
            return self._subs.pop(token, None) is not None

    def subscriber_count(self, kind=None):
        with self._lock:
            if kind is None:
                return len(self._subs)
            return sum(1 for sub_kind, _ in self._subs.values()
                       if sub_kind is None or sub_kind == kind)

    def publish(self, event):
        with self._lock:
            targets = [(kind, handler)
                       for kind, handler in self._subs.values()
                       if kind is None or kind == event.kind]
        delivered = 0
        failed = 0
        for _kind, handler in targets:
            try:
                handler(event)
                delivered += 1
            except Exception:
                # 订阅者失败不中断其他订阅者、不让发布者失败。
                failed += 1
        return delivered, failed
