from pathlib import Path
from playwright.sync_api import sync_playwright
import json,subprocess
p=Path(__file__).resolve().parent.parent; chapters=json.loads((p/'chapters.json').read_text()); svg=(p/'irohnet-explainer.svg').read_text(); frames=Path('/tmp/irohnet_teaser');frames.mkdir(exist_ok=True)
shots=[(0,1.1,3.0),(1,3.0,3.0),(6,7.0,3.0),(7,7.0,3.0),(9,7.0,3.0),(13,6.0,3.0)]; fps=8;count=0
with sync_playwright() as w:
 b=w.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
 pg=b.new_page(viewport={'width':864,'height':486},device_scale_factor=1,reduced_motion='no-preference')
 pg.set_content('<html><body style="margin:0;overflow:hidden;background:#07111b">'+svg+'<style>svg{width:100vw;height:100vh;display:block}</style></body></html>');pg.locator('svg').evaluate('(s)=>s.pauseAnimations()')
 for i,offset,length in shots:
  for f in range(int(length*fps)):
   t=chapters[i]['start']+offset+f/fps
   pg.locator('svg').evaluate('(s,t)=>s.setCurrentTime(t)',t)
   pg.screenshot(path=str(frames/f'{count:04}.png'));count+=1
 b.close()
subprocess.run(['ffmpeg','-hide_banner','-loglevel','error','-y','-framerate',str(fps),'-i',str(frames/'%04d.png'),'-vf','split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle','-loop','0',str(p/'irohnet-readme-preview.gif')],check=True)
subprocess.run(['ffmpeg','-hide_banner','-loglevel','error','-y','-framerate',str(fps),'-i',str(frames/'%04d.png'),'-c:v','libx264','-crf','19','-pix_fmt','yuv420p','-movflags','+faststart',str(p/'irohnet-readme-preview.mp4')],check=True)
print('Rendered',count,'frames',len(shots)*3,'seconds', (p/'irohnet-readme-preview.gif').stat().st_size)
