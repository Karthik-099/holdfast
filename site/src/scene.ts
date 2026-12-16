// Hero scene: an AI agent (core) inside its guardrails (lattice shell). Exfiltration attempts leave the core,
// hit the shell and are stopped, each leaving a ripple: the product in one picture.
import * as THREE from 'three'

const SKY = 0x38bdf8
const RED = 0xf43f5e
const SHELL_R = 2.15
const PACKETS = 28
const RIPPLES = 14

export function mountScene(canvas: HTMLCanvasElement): () => void {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'low-power' })
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
  const scene = new THREE.Scene()
  const camera = new THREE.PerspectiveCamera(38, 1, 0.1, 100)
  camera.position.set(0, 0.4, 8.2)

  const world = new THREE.Group()
  scene.add(world)

  // agent core: dark faceted body with bright edges
  const coreGeo = new THREE.IcosahedronGeometry(0.72, 1)
  world.add(new THREE.Mesh(coreGeo, new THREE.MeshBasicMaterial({ color: 0x0b1424 })))
  const coreEdges = new THREE.LineSegments(new THREE.EdgesGeometry(coreGeo), new THREE.LineBasicMaterial({ color: SKY }))
  world.add(coreEdges)
  const inner = new THREE.Mesh(new THREE.IcosahedronGeometry(0.34, 0), new THREE.MeshBasicMaterial({ color: SKY, wireframe: true, transparent: true, opacity: 0.6 }))
  world.add(inner)

  // guardrail shell: geodesic lattice with nodes
  const shellGeo = new THREE.IcosahedronGeometry(SHELL_R, 3)
  world.add(new THREE.LineSegments(new THREE.EdgesGeometry(shellGeo, 1), new THREE.LineBasicMaterial({ color: SKY, transparent: true, opacity: 0.13 })))
  world.add(new THREE.Points(shellGeo, new THREE.PointsMaterial({ color: SKY, size: 0.035, transparent: true, opacity: 0.55 })))

  // policy rings: the layers a request passes (egress policy, tool allow-list, runtime)
  const rings = [1.25, 1.55, 1.85].map((r, i) => {
    const m = new THREE.Mesh(new THREE.TorusGeometry(r, 0.006, 6, 160), new THREE.MeshBasicMaterial({ color: SKY, transparent: true, opacity: 0.35 - i * 0.08 }))
    m.rotation.set(Math.PI / 2 + i * 0.5, i * 0.7, 0)
    world.add(m)
    return m
  })

  // exfiltration packets
  const packetMat = new THREE.MeshBasicMaterial({ color: RED })
  const packets = new THREE.InstancedMesh(new THREE.SphereGeometry(0.035, 8, 8), packetMat, PACKETS)
  world.add(packets)
  const dirs: THREE.Vector3[] = []
  const dist: number[] = []
  const speed: number[] = []
  const spawn = (i: number, start = 0.75) => {
    dirs[i] = new THREE.Vector3().randomDirection()
    dist[i] = start
    speed[i] = 0.55 + Math.random() * 0.5
  }
  for (let i = 0; i < PACKETS; i++) spawn(i, 0.75 + Math.random() * (SHELL_R - 0.75))

  // trails: a short line behind each packet
  const trailPos = new Float32Array(PACKETS * 6)
  const trailGeo = new THREE.BufferGeometry()
  trailGeo.setAttribute('position', new THREE.BufferAttribute(trailPos, 3))
  world.add(new THREE.LineSegments(trailGeo, new THREE.LineBasicMaterial({ color: RED, transparent: true, opacity: 0.45 })))

  // impact ripples on the shell
  const ripples = Array.from({ length: RIPPLES }, () => {
    const m = new THREE.Mesh(new THREE.RingGeometry(0.06, 0.08, 40), new THREE.MeshBasicMaterial({ color: RED, transparent: true, opacity: 0, side: THREE.DoubleSide }))
    m.userData.age = 1
    world.add(m)
    return m
  })
  let nextRipple = 0
  const impact = (at: THREE.Vector3) => {
    const r = ripples[nextRipple++ % RIPPLES]
    r.position.copy(at)
    r.lookAt(at.clone().multiplyScalar(2))
    r.userData.age = 0
  }

  // pointer parallax
  const target = { x: 0, y: 0 }
  const onPointer = (e: PointerEvent) => {
    target.x = (e.clientX / window.innerWidth - 0.5) * 0.6
    target.y = (e.clientY / window.innerHeight - 0.5) * 0.4
  }
  window.addEventListener('pointermove', onPointer, { passive: true })

  const resize = () => {
    const { clientWidth: w, clientHeight: h } = canvas
    if (!w || !h) return
    renderer.setSize(w, h, false)
    camera.aspect = w / h
    camera.updateProjectionMatrix()
  }
  const ro = new ResizeObserver(resize)
  ro.observe(canvas)
  resize()

  const m4 = new THREE.Matrix4()
  const p = new THREE.Vector3()
  let last = performance.now()
  const frame = (now: number) => {
    const dt = Math.min((now - last) / 1000, 0.05)
    last = now
    world.rotation.y += dt * 0.08
    world.rotation.x += (target.y - world.rotation.x) * 0.04
    world.position.x += (target.x - world.position.x) * 0.04
    coreEdges.rotation.y -= dt * 0.25
    inner.rotation.x += dt * 0.6
    inner.rotation.y += dt * 0.4
    rings.forEach((r, i) => (r.rotation.z += dt * (0.12 + i * 0.05) * (i % 2 ? -1 : 1)))

    for (let i = 0; i < PACKETS; i++) {
      dist[i] += speed[i] * dt
      if (dist[i] >= SHELL_R) {
        impact(dirs[i].clone().multiplyScalar(SHELL_R))
        spawn(i)
      }
      p.copy(dirs[i]).multiplyScalar(dist[i])
      packets.setMatrixAt(i, m4.makeTranslation(p.x, p.y, p.z))
      const tail = Math.max(0.75, dist[i] - 0.28)
      trailPos.set([p.x, p.y, p.z, dirs[i].x * tail, dirs[i].y * tail, dirs[i].z * tail], i * 6)
    }
    packets.instanceMatrix.needsUpdate = true
    trailGeo.attributes.position.needsUpdate = true

    for (const r of ripples) {
      if (r.userData.age >= 1) continue
      r.userData.age = Math.min(1, r.userData.age + dt * 1.4)
      const a = r.userData.age as number
      r.scale.setScalar(1 + a * 4)
      ;(r.material as THREE.MeshBasicMaterial).opacity = 0.9 * (1 - a)
    }
    renderer.render(scene, camera)
  }

  // animate only when visible, and never when the user asked for reduced motion
  const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  let visible = true
  const tick = (now: number) => frame(now)
  const sync = () => renderer.setAnimationLoop(visible && !document.hidden && !still ? tick : null)
  const io = new IntersectionObserver(([e]) => { visible = e.isIntersecting; sync() })
  io.observe(canvas)
  document.addEventListener('visibilitychange', sync)
  if (still) frame(performance.now())
  sync()

  return () => {
    renderer.setAnimationLoop(null)
    io.disconnect()
    ro.disconnect()
    window.removeEventListener('pointermove', onPointer)
    document.removeEventListener('visibilitychange', sync)
    renderer.dispose()
  }
}
