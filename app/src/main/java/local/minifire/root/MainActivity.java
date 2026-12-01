package local.minifire.root;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.util.Locale;

/** 零参数Root入口，不声明VPN，不自动开游戏、不自动启用规则。 */
public final class MainActivity extends Activity {
    private static final int LOG_REQUEST=12;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private LinearLayout layout;
    private TextView status,players;
    private Button pause;
    private boolean cleaning;
    private final Runnable refresh=new Runnable() {@Override public void run() {render();handler.postDelayed(this,1000);}};
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setFitsSystemWindows(true);
        layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);layout.setPadding(28,24,28,40);
        scroll.addView(layout);setContentView(scroll);
        label("迷你 UDP Root · 列表状态漏读修复 v0.15",22);
        label("不填IP、端口、队伍或目标。不建立VPN，游戏TCP保持直连。点击启动后需要给本工具Root权限。",16);
        label("v0.15修复已知弹药/装备列表挡住后续Status和无敌更新的问题，按原生列表事件及条目Reader读取边界；不猜未知格式，不增加逐枪日志、不扩大期限、不改伤害。v0.14实测仍无效，本版是实际解析修复候选，整体追踪/扣血仍待你实机验收。",14);
        button("一键启动（Root，无VPN）",()->{
            if(cleaning) {toast("清理中，请稍后");return;}
            if(RootService.active!=null) {toast("已有服务运行或正在停止");return;}
            try {startForegroundService(new Intent(this,RootService.class));} catch(Exception e) {toast(e.getMessage());}
        });
        button("立即停止并撤销本工具规则",()->{
            RootService service=RootService.active;
            if(service!=null) service.stopEverything();else toast("服务未运行；如担心残留，点击应急清理");
            render();
        });
        pause=button("暂停命中候选（保留可靠映射）",()->{
            RootService service=RootService.active;if(service==null) {toast("服务未运行");return;}
            service.engine.setRewrite(!service.engine.rewriteAllowed);render();
        });
        status=label("",14);players=label("",14);
        button("应急清理（仅删除本工具规则）",()->{
            if(cleaning) return;
            if(RootService.active!=null) {RootService.active.stopEverything();toast("先等待正常停止，再点应急清理");return;}
            cleaning=true;
            new Thread(()->{
                String result;
                try {result=RootService.emergencyCleanup(getApplicationContext());}
                catch(Exception e) {result="清理未确认："+e.getMessage();}
                final String message=result;runOnUiThread(()->{cleaning=false;toast(message);});
            },"root-manual-cleanup").start();
        });
        button("导出日志",()->{
            Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE,"minifire-root.log");
            startActivityForResult(intent,LOG_REQUEST);
        });
        label("使用：先停止旧VPN并退出游戏 → 一键启动并授予Root → 等待“Root已运行” → 手动进入授权测试房间。首次从对局中途开启可能缺失队伍表，请重进对局。",14);
        label("只处理游戏UID的IPv4 UDP；IPv6和TCP不处理。后端退出会撤销专用链，并有独立看门狗及队列fail-open；异常退出仍可能短时丢包，清理失败可重启设备恢复临时规则。",14);
        label("未用隐藏Root、Hook检测接口或关闭SELinux。只是不创建本工具的VPN；其他VPN仍需你手动关闭。",14);
    }
    private TextView label(String text,int size) {TextView v=new TextView(this);v.setText(text);v.setTextSize(size);v.setPadding(0,12,0,10);layout.addView(v);return v;}
    private Button button(String text,Runnable action) {Button b=new Button(this);b.setText(text);b.setOnClickListener(v->action.run());layout.addView(b);return b;}
    private void toast(String text) {Toast.makeText(this,text==null?"操作失败":text,Toast.LENGTH_LONG).show();}
    private void render() {
        RootService service=RootService.active;
        if(service==null) {status.setText("状态："+RootService.state);players.setText("服务未运行，无活动缓存。");return;}
        PacketEngine engine=service.engine;UtpCodec c=engine.codec;c.target(SystemClock.elapsedRealtime());
        pause.setText(engine.rewriteAllowed?"暂停命中候选（保留可靠映射）":"恢复命中候选");
        status.setText("状态："+RootService.state+"\n模式：Root NFQUEUE / 无VPN / TCP直连\n自动识别："+engine.endpoint
            +"\n观察出/入="+engine.outgoing+" / "+engine.incoming+"\n坐标="+c.coordinates+" 弹道="+c.trajectories
            +"\n替换包已返回后端="+engine.changed+"（不代表内核发送或命中）\n跳过="+engine.skipped+" 解析回退="+c.malformed
            +"\n本端ID="+c.selfId+" 目标ID="+c.targetId+"\n选敌："+c.selectionState+"\n"+c.reliableState()+"\n"+c.hitState()+"\n最近："+c.lastChange+"\n后端："+service.lastBackend);
        long now=SystemClock.elapsedRealtime();StringBuilder text=new StringBuilder("自动识别的玩家：\n");
        for(UtpCodec.Player p:c.snapshot()) text.append(String.format(Locale.ROOT,"%d (%.2f, %.2f, %.2f) %s / %s%s\n",p.id,p.x,p.y,p.z,c.relation(p.id),c.lifeState(p.id),now-p.seen>1200?" / 坐标过期":""));
        players.setText(text);
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request==LOG_REQUEST && result==RESULT_OK && data!=null && data.getData()!=null) {
            try(FileInputStream input=openFileInput("root-session.log");OutputStream output=getContentResolver().openOutputStream(data.getData())) {
                if(output==null) throw new IllegalArgumentException("目标不可写");
                byte[] buffer=new byte[8192];int n;while((n=input.read(buffer))!=-1) output.write(buffer,0,n);toast("日志已导出");
            } catch(Exception e) {toast("导出失败："+e.getMessage());}
        }
    }
    @Override protected void onResume() {super.onResume();handler.post(refresh);}
    @Override protected void onPause() {handler.removeCallbacks(refresh);super.onPause();}
}